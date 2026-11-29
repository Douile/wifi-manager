#!/usr/bin/lua
--[[
wifi-sync.lua: sync OpenWrt Wi-Fi state with the session API.

For every network returned by GET /networks it finds the matching wifi-iface
sections (mode "ap", same SSID name) and:

  * enables/disables them:  enabled when the network has an active session,
    or when the network has disable_when_not_in_use = false (always on)
  * rewrites the multi-PSK file used by hostapd (wpa_psk_file) so it holds
    exactly the currently active passwords

Only SSIDs listed in ALLOWED_SSIDS (below) are ever touched, even if the API
returns other networks or SSIDs. Interfaces whose SSID is not allowed, or not
known to the API, are left exactly as they are.
If the API cannot be reached or returns garbage, nothing is changed.

Usage:  lua wifi-sync.lua [--dry-run]
Config: WIFI_API_URL environment variable, or edit API_URL below.

Needs: lua, libuci-lua, and luci-lib-jsonc (or lua-cjson).
]]

local API_URL = os.getenv("WIFI_API_URL") or "http://192.168.1.10:3000/networks"
-- Kept on flash so interfaces can start at boot; a file is only rewritten when
-- its content changes. Use "/tmp/wifi-sessions" to avoid flash writes, but then
-- the files vanish on reboot until this script runs again.
local PSK_DIR = "/etc/wifi-sessions"

-- Allowlist: the only SSIDs this script may enable, disable or change passwords
-- for. Exact, case-sensitive matches. An empty list means nothing is managed.
local ALLOWED_SSIDS = {
  "Guest",
  -- "Office",
}

local WILDCARD_MAC = "00:00:00:00:00:00" -- any station may use the passphrase
local PLACEHOLDER_MARK = "# no active passwords"

local DRY_RUN = false
for _, a in ipairs(arg or {}) do
  if a == "--dry-run" then DRY_RUN = true end
end

-- ---------- helpers ----------

local function say(msg) print("wifi-sync: " .. msg) end

-- Action messages also go to syslog.
local function log(msg)
  say(msg)
  os.execute("logger -t wifi-sync " .. "'" .. (msg:gsub("'", "'\\''")) .. "'")
end

local function shell_quote(s)
  return "'" .. (tostring(s):gsub("'", "'\\''")) .. "'"
end

local function capture(cmd)
  local p = io.popen(cmd)
  if not p then return nil end
  local out = p:read("*a")
  p:close()
  return out
end

local function read_file(path)
  local f = io.open(path, "r")
  if not f then return nil end
  local s = f:read("*a")
  f:close()
  return s
end

-- Write via temp file + rename so hostapd never sees a half-written file.
local function write_file(path, content)
  os.execute("mkdir -p " .. shell_quote(path:match("^(.*)/[^/]*$") or "."))
  local tmp = path .. ".tmp"
  local f = assert(io.open(tmp, "w"))
  os.execute("chmod 600 " .. shell_quote(tmp)) -- before any secret is written
  f:write(content)
  f:close()
  assert(os.rename(tmp, path))
end

local function is_true(v)
  return v == "1" or v == "on" or v == "true" or v == "yes" or v == "enabled"
end

-- ---------- JSON ----------

local json_decode
do
  local ok, jsonc = pcall(require, "luci.jsonc")
  if ok then
    json_decode = jsonc.parse -- returns nil on error
  else
    local ok2, cjson = pcall(require, "cjson")
    if ok2 then
      json_decode = function(s)
        local ok3, v = pcall(cjson.decode, s)
        return ok3 and v or nil
      end
    end
  end
end
if not json_decode then
  io.stderr:write("wifi-sync: no JSON library found (install luci-lib-jsonc or lua-cjson)\n")
  os.exit(2)
end

-- ---------- fetch ----------

local FETCHERS = {
  "uclient-fetch -q -T 10 -O - %s 2>/dev/null",
  "wget -q -T 10 -O - %s 2>/dev/null",
  "curl -fsS -m 10 %s 2>/dev/null",
}

local function fetch(url)
  for _, tmpl in ipairs(FETCHERS) do
    local body = capture(string.format(tmpl, shell_quote(url)))
    if body and body ~= "" then return body end
  end
  return nil
end

-- ---------- PSK file handling ----------

-- hostapd accepts a passphrase of 8-63 characters or a 64-digit hex key.
local function valid_psk(pw)
  if type(pw) ~= "string" or pw:find("%c") then return false end
  return (#pw >= 8 and #pw <= 63) or (pw:match("^%x+$") ~= nil and #pw == 64)
end

local function random_psk()
  local f = assert(io.open("/dev/urandom", "rb"))
  local bytes = f:read(32)
  f:close()
  return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

-- Content of the wpa_psk_file for a list of passwords. With no passwords we
-- write a random unguessable key so hostapd still has a valid PSK to load and
-- nobody can join. An existing placeholder is kept so the file stays stable.
local function build_psk_content(passwords, old)
  if #passwords == 0 then
    if old and old:sub(1, #PLACEHOLDER_MARK) == PLACEHOLDER_MARK then return old end
    return PLACEHOLDER_MARK .. "\n" .. WILDCARD_MAC .. " " .. random_psk() .. "\n"
  end
  table.sort(passwords)
  local lines = {}
  for _, pw in ipairs(passwords) do
    lines[#lines + 1] = WILDCARD_MAC .. " " .. pw
  end
  return table.concat(lines, "\n") .. "\n"
end

-- ---------- runtime interface names (uci section -> wlanX) ----------

local function ifname_map()
  local map = {}
  local out = capture("ubus call network.wireless status 2>/dev/null")
  local status = out and json_decode(out)
  if type(status) == "table" then
    for _, radio in pairs(status) do
      for _, i in ipairs(radio.interfaces or {}) do
        if i.section and i.ifname then map[i.section] = i.ifname end
      end
    end
  end
  return map
end

-- ---------- main ----------

local allowed = {}
for _, ssid in ipairs(ALLOWED_SSIDS) do allowed[ssid] = true end
if next(allowed) == nil then
  say("ALLOWED_SSIDS is empty; nothing to manage")
  os.exit(0)
end

local body = fetch(API_URL)
if not body then
  io.stderr:write("wifi-sync: could not fetch " .. API_URL .. "; leaving Wi-Fi unchanged\n")
  os.exit(1)
end

local networks = json_decode(body)
if type(networks) ~= "table" then
  io.stderr:write("wifi-sync: API response was not valid JSON; leaving Wi-Fi unchanged\n")
  os.exit(1)
end

-- Work out the desired state per network and index networks by SSID name.
local by_ssid = {}
for _, net in ipairs(networks) do
  local passwords, seen = {}, {}
  local active = net.active_passwords or {}
  for _, a in ipairs(active) do
    if valid_psk(a.password) then
      if not seen[a.password] then
        seen[a.password] = true
        passwords[#passwords + 1] = a.password
      end
    else
      say(string.format("ignoring invalid password for user '%s' on network '%s' (WPA needs 8-63 characters)",
        tostring(a.user_name), tostring(net.name)))
    end
  end
  net.passwords = passwords
  net.want_enabled = (#active > 0) or not net.disable_when_not_in_use

  -- Only allowlisted SSIDs are indexed, so only their interfaces can be touched.
  for _, s in ipairs(net.ssids or {}) do
    if s.ssid and allowed[s.ssid] and not by_ssid[s.ssid] then by_ssid[s.ssid] = net end
  end
end

local uci = require("uci")
local cur = uci.cursor()

-- Collect first, modify after (don't change config while iterating it).
local ifaces = {}
cur:foreach("wireless", "wifi-iface", function(s)
  if (s.mode or "ap") == "ap" and s.ssid and by_ssid[s.ssid] then
    ifaces[#ifaces + 1] = s
  end
end)

local uci_changed = false
local psk_changed = {} -- enabled interfaces whose PSK file content changed

for _, s in ipairs(ifaces) do
  local name = s[".name"]
  local net = by_ssid[s.ssid]
  local want = net.want_enabled
  local disabled = is_true(s.disabled)

  -- 1. enable / disable
  if want and disabled then
    log(string.format("enabling '%s' (%s): network '%s' has active sessions", s.ssid, name, net.name))
    if not DRY_RUN then cur:delete("wireless", name, "disabled") end
    uci_changed = true
  elseif not want and not disabled then
    log(string.format("disabling '%s' (%s): network '%s' has no active sessions", s.ssid, name, net.name))
    if not DRY_RUN then cur:set("wireless", name, "disabled", "1") end
    uci_changed = true
  end

  -- 2. passwords
  if (s.encryption or ""):match("^psk") then
    local path = PSK_DIR .. "/" .. (name:gsub("[^%w_%-]", "_")) .. ".psk"

    if s.wpa_psk_file ~= path then
      if not DRY_RUN then cur:set("wireless", name, "wpa_psk_file", path) end
      uci_changed = true
    end
    if s.key and s.key ~= "" then
      say(string.format("'%s' (%s) still has a static 'key'; it stays valid next to the API passwords. "
        .. "Remove it with: uci delete wireless.%s.key", s.ssid, name, name))
    end

    local old = read_file(path)
    local new = build_psk_content(net.passwords, old)
    if new ~= old then
      log(string.format("updating passwords for '%s' (%s): %d active", s.ssid, name, #net.passwords))
      if not DRY_RUN then write_file(path, new) end
      if want then psk_changed[#psk_changed + 1] = name end
    end
  else
    say(string.format("'%s' (%s) does not use PSK encryption (encryption='%s'); passwords not managed",
      s.ssid, name, tostring(s.encryption)))
  end
end

if DRY_RUN then
  say("dry run: no changes written")
  os.exit(0)
end

-- Resolve runtime interface names before anything gets restarted.
local ifnames = (#psk_changed > 0) and ifname_map() or {}

if uci_changed then
  cur:save("wireless")
  cur:commit("wireless")
  log("wireless config changed; running 'wifi reload'")
  os.execute("wifi reload")
end

-- Tell running hostapd instances to re-read their PSK file. Best effort: an
-- interface that is restarting will read the new file on startup anyway.
for _, name in ipairs(psk_changed) do
  local ifname = ifnames[name]
  if ifname then
    os.execute("hostapd_cli -i " .. shell_quote(ifname) .. " reload_wpa_psk >/dev/null 2>&1")
  else
    say("no running interface found for " .. name .. "; new passwords apply on next start")
  end
end
