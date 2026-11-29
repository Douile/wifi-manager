use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, FromRow, PgPool};
use std::collections::HashMap;

// ---------- Error handling ----------

struct AppError(sqlx::Error);

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match &self.0 {
            sqlx::Error::RowNotFound => (StatusCode::NOT_FOUND, "not found").into_response(),
            sqlx::Error::Database(e) => {
                if e.is_foreign_key_violation() {
                    (StatusCode::BAD_REQUEST, "referenced row does not exist").into_response()
                } else if e.is_check_violation() {
                    (StatusCode::BAD_REQUEST, "end_time must be after start_time").into_response()
                } else if e.code().as_deref() == Some("22P02") {
                    // invalid_text_representation, e.g. a malformed MAC address
                    (
                        StatusCode::BAD_REQUEST,
                        "invalid value (check bssid format)",
                    )
                        .into_response()
                } else {
                    eprintln!("database error: {e}");
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
                }
            }
            other => {
                eprintln!("error: {other}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
            }
        }
    }
}

type Created<T> = Result<(StatusCode, Json<T>), AppError>;
type Updated<T> = Result<Json<T>, AppError>;

// ---------- Network ----------

#[derive(Serialize, FromRow)]
struct Network {
    id: i32,
    name: String,
    disable_when_not_in_use: bool,
}

#[derive(Deserialize)]
struct NewNetwork {
    name: String,
    disable_when_not_in_use: bool,
}

#[derive(Deserialize)]
struct UpdateNetwork {
    name: Option<String>,
    disable_when_not_in_use: Option<bool>,
}

async fn create_network(State(db): State<PgPool>, Json(b): Json<NewNetwork>) -> Created<Network> {
    let row = sqlx::query_as::<_, Network>(
        "INSERT INTO network (name, disable_when_not_in_use) VALUES ($1, $2)
         RETURNING id, name, disable_when_not_in_use",
    )
    .bind(b.name)
    .bind(b.disable_when_not_in_use)
    .fetch_one(&db)
    .await?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn update_network(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
    Json(b): Json<UpdateNetwork>,
) -> Updated<Network> {
    let row = sqlx::query_as::<_, Network>(
        "UPDATE network SET
           name = COALESCE($2, name),
           disable_when_not_in_use = COALESCE($3, disable_when_not_in_use)
         WHERE id = $1
         RETURNING id, name, disable_when_not_in_use",
    )
    .bind(id)
    .bind(b.name)
    .bind(b.disable_when_not_in_use)
    .fetch_one(&db)
    .await?;
    Ok(Json(row))
}

// ---------- SSID ----------

#[derive(Serialize, FromRow)]
struct Ssid {
    id: i32,
    network_id: i32,
    ssid: String,
    bssid: String,
    band: String,
}

#[derive(Deserialize)]
struct NewSsid {
    network_id: i32,
    ssid: String,
    bssid: String, // e.g. "aa:bb:cc:dd:ee:ff"
    band: String,
}

#[derive(Deserialize)]
struct UpdateSsid {
    ssid: Option<String>,
    bssid: Option<String>,
    band: Option<String>,
}

async fn create_ssid(State(db): State<PgPool>, Json(b): Json<NewSsid>) -> Created<Ssid> {
    let row = sqlx::query_as::<_, Ssid>(
        "INSERT INTO ssid (network_id, ssid, bssid, band) VALUES ($1, $2, $3::macaddr, $4)
         RETURNING id, network_id, ssid, bssid::text AS bssid, band",
    )
    .bind(b.network_id)
    .bind(b.ssid)
    .bind(b.bssid)
    .bind(b.band)
    .fetch_one(&db)
    .await?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn update_ssid(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
    Json(b): Json<UpdateSsid>,
) -> Updated<Ssid> {
    let row = sqlx::query_as::<_, Ssid>(
        "UPDATE ssid SET
           ssid = COALESCE($2, ssid),
           bssid = COALESCE($3::macaddr, bssid),
           band = COALESCE($4, band)
         WHERE id = $1
         RETURNING id, network_id, ssid, bssid::text AS bssid, band",
    )
    .bind(id)
    .bind(b.ssid)
    .bind(b.bssid)
    .bind(b.band)
    .fetch_one(&db)
    .await?;
    Ok(Json(row))
}

async fn delete_ssid(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
) -> Result<StatusCode, AppError> {
    let res = sqlx::query("DELETE FROM ssid WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError(sqlx::Error::RowNotFound));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- User ----------
// The password is accepted on create/update but never returned in responses.

#[derive(Serialize, FromRow)]
struct User {
    id: i32,
    network_id: i32,
    name: String,
    description: String,
}

#[derive(Deserialize)]
struct NewUser {
    network_id: i32,
    name: String,
    description: String,
    password: String,
}

#[derive(Deserialize)]
struct UpdateUser {
    name: Option<String>,
    description: Option<String>,
    password: Option<String>,
}

async fn create_user(State(db): State<PgPool>, Json(b): Json<NewUser>) -> Created<User> {
    let row = sqlx::query_as::<_, User>(
        r#"INSERT INTO "user" (network_id, name, description, password) VALUES ($1, $2, $3, $4)
           RETURNING id, network_id, name, description"#,
    )
    .bind(b.network_id)
    .bind(b.name)
    .bind(b.description)
    .bind(b.password)
    .fetch_one(&db)
    .await?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn update_user(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
    Json(b): Json<UpdateUser>,
) -> Updated<User> {
    let row = sqlx::query_as::<_, User>(
        r#"UPDATE "user" SET
             name = COALESCE($2, name),
             description = COALESCE($3, description),
             password = COALESCE($4, password)
           WHERE id = $1
           RETURNING id, network_id, name, description"#,
    )
    .bind(id)
    .bind(b.name)
    .bind(b.description)
    .bind(b.password)
    .fetch_one(&db)
    .await?;
    Ok(Json(row))
}

// A user's activations reference the user, so they are deleted in the same
// transaction. This also ends any session the user currently has.
async fn delete_user(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
) -> Result<StatusCode, AppError> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM user_activation WHERE user_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query(r#"DELETE FROM "user" WHERE id = $1"#)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError(sqlx::Error::RowNotFound)); // tx is dropped, so it rolls back
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_users(State(db): State<PgPool>) -> Result<Json<Vec<User>>, AppError> {
    let rows = sqlx::query_as::<_, User>(
        r#"SELECT id, network_id, name, description FROM "user" ORDER BY id"#,
    )
    .fetch_all(&db)
    .await?;
    Ok(Json(rows))
}

// ---------- User activation ----------

#[derive(Serialize, FromRow)]
struct UserActivation {
    id: i32,
    user_id: i32,
    network_id: i32,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
}

#[derive(Deserialize)]
struct NewUserActivation {
    user_id: i32,
    network_id: i32,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
}

#[derive(Deserialize)]
struct UpdateUserActivation {
    end_time: DateTime<Utc>,
}

async fn create_user_activation(
    State(db): State<PgPool>,
    Json(b): Json<NewUserActivation>,
) -> Created<UserActivation> {
    let row = sqlx::query_as::<_, UserActivation>(
        "INSERT INTO user_activation (user_id, network_id, start_time, end_time)
         VALUES ($1, $2, $3, $4)
         RETURNING id, user_id, network_id, start_time, end_time",
    )
    .bind(b.user_id)
    .bind(b.network_id)
    .bind(b.start_time)
    .bind(b.end_time)
    .fetch_one(&db)
    .await?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn update_user_activation(
    State(db): State<PgPool>,
    Path(id): Path<i32>,
    Json(b): Json<UpdateUserActivation>,
) -> Updated<UserActivation> {
    let row = sqlx::query_as::<_, UserActivation>(
        "UPDATE user_activation SET end_time = $2 WHERE id = $1
         RETURNING id, user_id, network_id, start_time, end_time",
    )
    .bind(id)
    .bind(b.end_time)
    .fetch_one(&db)
    .await?;
    Ok(Json(row))
}

// ---------- Network overview (networks + SSIDs + active passwords) ----------

#[derive(FromRow)]
struct ActivePasswordRow {
    network_id: i32,
    activation_id: i32,
    user_id: i32,
    user_name: String,
    password: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
}

#[derive(Serialize)]
struct ActivePassword {
    activation_id: i32,
    user_id: i32,
    user_name: String,
    password: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
}

#[derive(Serialize)]
struct NetworkDetails {
    id: i32,
    name: String,
    disable_when_not_in_use: bool,
    ssids: Vec<Ssid>,
    active_passwords: Vec<ActivePassword>,
}

async fn list_networks(State(db): State<PgPool>) -> Result<Json<Vec<NetworkDetails>>, AppError> {
    // One timestamp for the whole request so the result is consistent.
    let now = Utc::now();

    let networks = sqlx::query_as::<_, Network>(
        "SELECT id, name, disable_when_not_in_use FROM network ORDER BY id",
    )
    .fetch_all(&db)
    .await?;

    let ssids = sqlx::query_as::<_, Ssid>(
        "SELECT id, network_id, ssid, bssid::text AS bssid, band FROM ssid ORDER BY id",
    )
    .fetch_all(&db)
    .await?;

    // Active = start_time <= now < end_time
    let active = sqlx::query_as::<_, ActivePasswordRow>(
        r#"SELECT ua.network_id, ua.id AS activation_id, ua.start_time, ua.end_time,
                  u.id AS user_id, u.name AS user_name, u.password
           FROM user_activation ua
           JOIN "user" u ON u.id = ua.user_id
           WHERE ua.start_time <= $1 AND $1 < ua.end_time
           ORDER BY ua.id"#,
    )
    .bind(now)
    .fetch_all(&db)
    .await?;

    let mut ssids_by_network: HashMap<i32, Vec<Ssid>> = HashMap::new();
    for s in ssids {
        ssids_by_network.entry(s.network_id).or_default().push(s);
    }

    let mut active_by_network: HashMap<i32, Vec<ActivePassword>> = HashMap::new();
    for a in active {
        active_by_network
            .entry(a.network_id)
            .or_default()
            .push(ActivePassword {
                activation_id: a.activation_id,
                user_id: a.user_id,
                user_name: a.user_name,
                password: a.password,
                start_time: a.start_time,
                end_time: a.end_time,
            });
    }

    let result = networks
        .into_iter()
        .map(|n| NetworkDetails {
            ssids: ssids_by_network.remove(&n.id).unwrap_or_default(),
            active_passwords: active_by_network.remove(&n.id).unwrap_or_default(),
            id: n.id,
            name: n.name,
            disable_when_not_in_use: n.disable_when_not_in_use,
        })
        .collect();

    Ok(Json(result))
}

// ---------- Static web UI ----------

async fn index() -> Html<&'static str> {
    Html(include_str!("index.html"))
}

// Local copy of the uqr QR code library (see scripts/fetch-uqr.sh). Browsers
// refuse to run ES modules unless they are served with a JavaScript MIME type.
async fn uqr_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_str!("../vendor/uqr/uqr.mjs"),
    )
}

// ---------- Schema ----------

// schema.sql only uses CREATE TABLE IF NOT EXISTS, so running it on every
// start is safe. The advisory lock makes concurrent instances take turns
// instead of racing each other; it is released when the transaction ends.
async fn init_schema(db: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(724815)")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("./schema.sql"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

// ---------- Main ----------

#[tokio::main]
async fn main() {
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let db = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("failed to connect to database");

    init_schema(&db)
        .await
        .expect("failed to initialize database schema");

    let app = Router::new()
        .route("/", get(index))
        .route("/uqr.mjs", get(uqr_js))
        .route("/networks", post(create_network).get(list_networks))
        .route("/networks/{id}", patch(update_network))
        .route("/ssids", post(create_ssid))
        .route("/ssids/{id}", patch(update_ssid).delete(delete_ssid))
        .route("/users", post(create_user).get(list_users))
        .route("/users/{id}", patch(update_user).delete(delete_user))
        .route("/user_activations", post(create_user_activation))
        .route("/user_activations/{id}", patch(update_user_activation))
        .with_state(db);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    println!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}
