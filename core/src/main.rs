use axum::{extract::State, http::StatusCode, routing::{get, post, put}, Json, Router};
use serde::Deserialize;
use std::{net::SocketAddr, sync::{Arc, Mutex}};
use tower_http::trace::TraceLayer;
use kryptonix_core::{Store, sha256_file};
use serde_json::{json, Value};

type Shared = Arc<Mutex<Store>>;

#[derive(Deserialize)]
struct AddIndicator { kind:String, value:String, source:Option<String>, confidence:Option<u8> }
#[derive(Deserialize)]
struct Check { kind:String, value:String }
#[derive(Deserialize)]
struct NewEvent { category:String, severity:String, summary:String }
#[derive(Deserialize)]
struct Mode { mode:String }
#[derive(Deserialize)]
struct HashRequest { path:String }

fn error(message: String) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":message})))
}

async fn health() -> Json<Value> { Json(json!({"ok":true,"service":"kryptonix-core"})) }
async fn status(State(db):State<Shared>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    let s = db.status().map_err(error)?;
    Ok(Json(serde_json::to_value(s).unwrap()))
}
async fn indicators(State(db):State<Shared>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    Ok(Json(json!({"items":db.indicators().map_err(error)?})))
}
async fn add_indicator(State(db):State<Shared>, Json(input):Json<AddIndicator>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    db.add_indicator(&input.kind,&input.value,input.source.as_deref().unwrap_or("manual"),input.confidence.unwrap_or(50)).map_err(error)?;
    db.record_event("threat-intelligence","info",&format!("Indicator registered: {} {}",input.kind,input.value)).map_err(error)?;
    Ok(Json(json!({"saved":true})))
}
async fn check(State(db):State<Shared>, Json(input):Json<Check>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    let found = db.check_indicator(&input.kind,&input.value).map_err(error)?;
    Ok(Json(json!({"match":found.is_some(),"indicator":found,"meaning":"Exact local indicator match only; not a complete safety verdict."})))
}
async fn events(State(db):State<Shared>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    Ok(Json(json!({"items":db.events().map_err(error)?})))
}
async fn add_event(State(db):State<Shared>, Json(input):Json<NewEvent>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    db.record_event(&input.category,&input.severity,&input.summary).map_err(error)?;
    Ok(Json(json!({"saved":true})))
}
async fn get_mode(State(db):State<Shared>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    Ok(Json(json!({"mode":db.mode().map_err(error)?})))
}
async fn put_mode(State(db):State<Shared>, Json(input):Json<Mode>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let db = db.lock().map_err(|_| error("database lock poisoned".into()))?;
    db.set_mode(&input.mode).map_err(error)?;
    Ok(Json(json!({"saved":true,"mode":db.mode().map_err(error)?,"enforcement":"not implemented; setting is recorded only"})))
}
async fn hash_file(Json(input):Json<HashRequest>) -> Result<Json<Value>, (StatusCode,Json<Value>)> {
    let path = std::path::Path::new(&input.path);
    let digest = sha256_file(path).map_err(error)?;
    Ok(Json(json!({"sha256":digest,"note":"Hash only. No malware scan or safety verdict was performed."})))
}

#[tokio::main]
async fn main() {
    let db_path = std::env::var("KRYPTONIX_DB").unwrap_or_else(|_| "kryptonix.db".into());
    let store = Store::open(&db_path).expect("failed to open KRYPTONIX database");
    let shared = Arc::new(Mutex::new(store));
    let app = Router::new()
        .route("/health",get(health))
        .route("/api/status",get(status))
        .route("/api/indicators",get(indicators).post(add_indicator))
        .route("/api/check",post(check))
        .route("/api/events",get(events).post(add_event))
        .route("/api/mode",get(get_mode).put(put_mode))
        .route("/api/hash-file",post(hash_file))
        .layer(TraceLayer::new_for_http())
        .with_state(shared);
    let addr = SocketAddr::from(([127,0,0,1],8787));
    println!("KRYPTONIX local core listening on http://{addr}");
    println!("Loopback only. No remote administration or endpoint enforcement is enabled.");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind failed");
    axum::serve(listener,app).await.expect("server failed");
}
