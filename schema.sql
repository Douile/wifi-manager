CREATE TABLE IF NOT EXISTS network (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  disable_when_not_in_use BOOLEAN NOT NULL
);

CREATE TABLE IF NOT EXISTS ssid (
  id SERIAL PRIMARY KEY,
  network_id INTEGER NOT NULL REFERENCES network (id),
  ssid TEXT NOT NULL,
  bssid MACADDR NOT NULL,
  band TEXT NOT NULL -- 2.4/5GHz
);

-- "user" is a reserved word in Postgres, so it must always be quoted
CREATE TABLE IF NOT EXISTS "user" (
  id SERIAL PRIMARY KEY,
  network_id INTEGER NOT NULL REFERENCES network (id),
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_activation (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES "user" (id),
  network_id INTEGER NOT NULL REFERENCES network (id),
  start_time TIMESTAMPTZ NOT NULL,
  end_time TIMESTAMPTZ NOT NULL,
  CHECK (end_time > start_time)
);
