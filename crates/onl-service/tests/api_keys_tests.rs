use onl_service::api::{
    ApiKeySettings, ApiKeyStore, MemoryKeyStore, ProtectedKeyStore, RestApiOptions,
    RestApiRequest, RestApiRouter, RestApiServer, DEFAULT_API_URL,
};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use onl_service::ipc::PipeServer;
use std::sync::Arc;

const OLD_KEY: &str = "old-key-0123456789abcdef";
const NEW_KEY: &str = "new-key-0123456789abcdef";

fn change_request(key: Option<&str>) -> RestApiRequest {
    RestApiRequest::new(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"chrome"}"#,
        true,
        key.map(str::to_string),
    )
}

#[test]
fn options_remote_mode_keeps_wildcard_prefix_only_with_a_key() {
    let options = RestApiOptions::create(Some("http://+:47719/"), Some("secret"), true, false);
    assert!(options.remote_enabled());
    assert!(options.remote_requested());
    assert_eq!(options.urls(), &["http://+:47719/".to_string()]);
    assert!(options.has_api_key());
    assert!(!options.key_from_environment());

    let options = RestApiOptions::create(Some("http://+:47719/"), None, true, false);
    assert!(!options.remote_enabled());
    assert_eq!(options.urls(), &[DEFAULT_API_URL.to_string()]);
    assert!(!options.has_api_key());
}

#[test]
fn options_parse_urls_and_loopback_prefixes() {
    let options = RestApiOptions::create_with_environment(
        Some("http://127.0.0.1:47719; http://localhost:47720 , https://+:47721/ not-a-url, http://127.0.0.1:47719"),
        None,
        Some("env-key-0123456789abcdef"),
        false,
        false,
    );
    assert_eq!(options.urls(), &["http://127.0.0.1:47719/".to_string(), "http://localhost:47720/".to_string()]);
    assert!(options.key_from_environment());
    assert_eq!(options.api_key().as_deref(), Some("env-key-0123456789abcdef"));

    let options = RestApiOptions::create(Some("http://+:47719/; https://0.0.0.0:47720/"), Some("secret"), true, false);
    assert_eq!(options.urls().len(), 2);

    let options = RestApiOptions::create(Some("http://[::1]:47719/"), None, false, false);
    assert_eq!(options.urls(), &["http://[::1]:47719/".to_string()]);

    assert!(RestApiOptions::is_loopback_prefix("http://127.0.0.1:47719/"));
    assert!(RestApiOptions::is_loopback_prefix("http://127.0.0.2:47719/"));
    assert!(RestApiOptions::is_loopback_prefix("http://localhost:47719/"));
    assert!(RestApiOptions::is_loopback_prefix("http://[::1]:47719/"));
    assert!(!RestApiOptions::is_loopback_prefix("http://+:47719/"));
    assert!(!RestApiOptions::is_loopback_prefix("http://192.168.1.5:47719/"));
    assert!(!RestApiOptions::is_loopback_prefix("not a url"));

    let disabled = RestApiOptions::create(None, None, false, true);
    assert!(!disabled.enabled());
}

#[test]
fn options_saved_key_wins_over_environment_key() {
    let options = RestApiOptions::create_with_environment(None, Some(NEW_KEY), Some(OLD_KEY), false, false);
    assert_eq!(options.api_key().as_deref(), Some(NEW_KEY));
    assert!(!options.key_from_environment());
    assert_eq!(options.environment_api_key(), Some(OLD_KEY));

    let options = RestApiOptions::create_with_environment(None, None, Some(OLD_KEY), false, false);
    assert_eq!(options.api_key().as_deref(), Some(OLD_KEY));
    assert!(options.key_from_environment());
}

#[test]
fn environment_key_warnings() {
    let from_env = RestApiOptions::create_with_environment(None, None, Some(OLD_KEY), false, false);
    let warning = RestApiServer::environment_key_warning(&from_env).unwrap();
    assert!(warning.contains("onl api-key set"));
    assert!(warning.contains("every local user can read"));
    assert!(!warning.contains(OLD_KEY));

    let saved = RestApiOptions::create_with_environment(None, Some(NEW_KEY), Some(OLD_KEY), false, false);
    let warning = RestApiServer::environment_key_warning(&saved).unwrap();
    assert!(warning.contains("ignores this one"));

    assert!(RestApiServer::environment_key_warning(&RestApiOptions::create(None, Some(NEW_KEY), false, false)).is_none());
    let blank = RestApiOptions::create_with_environment(None, None, Some("   "), false, false);
    assert!(RestApiServer::environment_key_warning(&blank).is_none());
}

#[test]
fn set_api_key_saves_and_takes_effect_immediately_without_leaking() {
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(backend.clone(), options.clone());

    let reply = pipe.process_command("SET_API_KEY", &format!(r#"{{"key":"{NEW_KEY}"}}"#));
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true);
    assert!(value["message"].as_str().unwrap().contains("from now on"));
    assert!(!reply.contains(NEW_KEY));
    assert_eq!(store.saved().as_deref(), Some(NEW_KEY));
    assert!(router.authorize(&change_request(Some(NEW_KEY))).is_none());
    assert_eq!(router.authorize(&change_request(Some(OLD_KEY))).unwrap().status_code, 401);
}

#[test]
fn clear_api_key_removes_saved_key_and_refuses_mutations_right_away() {
    let store = Arc::new(MemoryKeyStore::with_saved(OLD_KEY));
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(backend.clone(), options.clone());

    let reply = pipe.process_command("CLEAR_API_KEY", "");
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true);
    assert!(value["message"].as_str().unwrap().contains("Removed the saved API key"));
    assert!(store.saved().is_none());
    assert_eq!(router.authorize(&change_request(Some(OLD_KEY))).unwrap().status_code, 403);

    // With no API key left configured, the actual mutation is refused with 403 too.
    let response = router.handle(change_request(Some(OLD_KEY)));
    assert_eq!(response.status_code, 403);
    assert!(response.body.contains("api key not configured"));
    assert_eq!(backend.rules().len(), 0);
}

#[test]
fn clear_api_key_goes_back_to_environment_key_as_next_start_would() {
    let store = Arc::new(MemoryKeyStore::with_saved(NEW_KEY));
    let options = RestApiOptions::create_with_environment(None, Some(NEW_KEY), Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(backend, options.clone());

    let reply = pipe.process_command("CLEAR_API_KEY", "");
    assert!(reply.contains("Environment value again"), "{reply}");
    assert!(options.key_from_environment());
    assert_eq!(options.api_key().as_deref(), Some(OLD_KEY));
    assert!(router.authorize(&change_request(Some(OLD_KEY))).is_none());
    assert_eq!(router.authorize(&change_request(Some(NEW_KEY))).unwrap().status_code, 401);
}

#[test]
fn set_api_key_rejects_bad_keys_and_keeps_the_one_in_use() {
    for (payload, expected) in [
        (r#"{"key":"short"}"#, "at least 16"),
        (r#"{"key":"has a space in the middle"}"#, "no spaces"),
        (r#"{"key":""}"#, "give a key"),
        (r#"{}"#, "give a key"),
    ] {
        let store = Arc::new(MemoryKeyStore::new());
        let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
        let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
        let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
        let pipe = PipeServer::new(backend);
        let reply = pipe.process_command("SET_API_KEY", payload);
        assert!(reply.contains("\"error\""), "{reply}");
        assert!(reply.contains(expected), "{payload}: {reply}");
        assert!(store.saved().is_none());
        assert_eq!(options.api_key().as_deref(), Some(OLD_KEY));
    }
}

#[test]
fn set_api_key_that_could_not_be_saved_keeps_the_old_key_and_does_not_leak() {
    let store = Arc::new(MemoryKeyStore::failing_saves());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend);
    let reply = pipe.process_command("SET_API_KEY", &format!(r#"{{"key":"{NEW_KEY}"}}"#));
    assert!(reply.contains("couldn't save the key: CredWrite failed"), "{reply}");
    assert!(!reply.contains(NEW_KEY));
    assert_eq!(options.api_key().as_deref(), Some(OLD_KEY));
}

#[test]
fn set_api_key_without_settings_says_unavailable_before_parsing() {
    let backend = Arc::new(InMemoryBackend::new());
    let pipe = PipeServer::new(backend);
    let reply = pipe.process_command("SET_API_KEY", "not json at all");
    assert!(reply.contains("API key settings unavailable"), "{reply}");
    let reply = pipe.process_command("CLEAR_API_KEY", "");
    assert!(reply.contains("API key settings unavailable"), "{reply}");
}

#[test]
fn set_api_key_invalid_json_never_echoes_the_payload() {
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options, store));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend);
    let secret = "super-secret-key-that-must-not-leak";
    let reply = pipe.process_command("SET_API_KEY", &format!("{{\"key\":\"{secret}"));
    assert_eq!(reply, r#"{"error":"invalid JSON: send {\"key\": \"...\"}"}"#);
    assert!(!reply.contains(secret));
}

#[test]
fn set_api_key_mentions_waiting_remote_access_and_environment_key() {
    let options = RestApiOptions::create(Some("http://+:47719/"), None, true, false);
    let settings = ApiKeySettings::with_store(options.clone(), Arc::new(MemoryKeyStore::new()));
    let message = settings.set(Some(NEW_KEY)).unwrap();
    assert!(message.contains("Remote access turns on at the next service start"), "{message}");

    let options = RestApiOptions::create_with_environment(None, None, Some(OLD_KEY), false, false);
    let settings = ApiKeySettings::with_store(options.clone(), Arc::new(MemoryKeyStore::new()));
    let message = settings.set(Some(NEW_KEY)).unwrap();
    assert!(message.contains("OPENNETLIMIT_API_KEY is still in the service's Environment value"), "{message}");

    let options = RestApiOptions::create(None, None, false, true);
    let settings = ApiKeySettings::with_store(options, Arc::new(MemoryKeyStore::new()));
    let message = settings.set(Some(NEW_KEY)).unwrap();
    assert!(message.contains("turned off (OPENNETLIMIT_API_DISABLED)"), "{message}");
}

#[test]
fn named_keys_can_be_created_listed_used_and_revoked_individually() {
    const LAPTOP_KEY: &str = "laptop-key-0123456789abcdef";
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(backend.clone(), options.clone());

    let reply = pipe.process_command(
        "CREATE_API_KEY",
        &format!(r#"{{"name":"Laptop","key":"{LAPTOP_KEY}"}}"#),
    );
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true, "{reply}");
    assert!(value["message"].as_str().unwrap().contains("Laptop"));
    assert!(!reply.contains(LAPTOP_KEY), "the secret must not be echoed: {reply}");

    // Both the old default key and the new named key work.
    assert!(router.authorize(&change_request(Some(LAPTOP_KEY))).is_none());
    let list = pipe.process_command("API_KEYS", "");
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    let keys = list["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    let laptop = keys.iter().find(|k| k["name"] == "Laptop").unwrap();
    assert!(laptop["lastUsedAt"].is_string(), "{list}");
    let default = keys.iter().find(|k| k["name"] == "default").unwrap();
    let default_id = default["id"].as_str().unwrap().to_string();
    assert!(default["lastUsedAt"].is_null(), "{list}");
    // Last-used is persisted to the store too.
    assert!(store
        .registered()
        .iter()
        .find(|k| k.name == "Laptop")
        .and_then(|k| k.last_used_at)
        .is_some());

    assert!(router.authorize(&change_request(Some(OLD_KEY))).is_none());

    // Revoking the named key stops only that key.
    let reply = pipe.process_command("REVOKE_API_KEY", r#"{"idOrName":"Laptop"}"#);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true, "{reply}");
    assert_eq!(
        router.authorize(&change_request(Some(LAPTOP_KEY))).unwrap().status_code,
        401
    );
    assert!(router.authorize(&change_request(Some(OLD_KEY))).is_none());

    // Revoking the remaining key by id leaves none configured.
    let reply = pipe.process_command("REVOKE_API_KEY", &format!(r#"{{"idOrName":"{default_id}"}}"#));
    assert!(reply.contains("\"ok\":true"), "{reply}");
    let response = router.handle(change_request(Some(OLD_KEY)));
    assert_eq!(response.status_code, 403);
    assert!(response.body.contains("api key not configured"));
    let list: serde_json::Value = serde_json::from_str(&pipe.process_command("API_KEYS", "")).unwrap();
    assert_eq!(list["keys"].as_array().unwrap().len(), 0);
}

#[test]
fn named_key_rules_reject_duplicates_and_unknown_revokes() {
    const LAPTOP_KEY: &str = "laptop-key-0123456789abcdef";
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend);

    let reply = pipe.process_command("CREATE_API_KEY", &format!(r#"{{"name":"Laptop","key":"{LAPTOP_KEY}"}}"#));
    assert!(reply.contains("\"ok\":true"), "{reply}");
    let reply = pipe.process_command("CREATE_API_KEY", &format!(r#"{{"name":"laptop","key":"{NEW_KEY}"}}"#));
    assert!(reply.contains("already an API key named"), "{reply}");
    assert!(!reply.contains(NEW_KEY));
    let reply = pipe.process_command("CREATE_API_KEY", &format!(r#"{{"name":"","key":"{NEW_KEY}"}}"#));
    // No name picks a free automatic name instead of colliding.
    assert!(reply.contains("\"ok\":true"), "{reply}");
    let reply = pipe.process_command("CREATE_API_KEY", r#"{"name":"bad","key":"short"}"#);
    assert!(reply.contains("at least 16"), "{reply}");
    let reply = pipe.process_command("REVOKE_API_KEY", r#"{"idOrName":"nope"}"#);
    assert!(reply.contains("no API key is named or has the id"), "{reply}");
    let reply = pipe.process_command("REVOKE_API_KEY", "");
    assert!(reply.contains("say which API key to revoke"), "{reply}");
}

#[test]
fn set_replaces_named_keys_with_a_single_default_key() {
    const LAPTOP_KEY: &str = "laptop-key-0123456789abcdef";
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, Some(OLD_KEY), false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(backend, options.clone());
    pipe.process_command("CREATE_API_KEY", &format!(r#"{{"name":"Laptop","key":"{LAPTOP_KEY}"}}"#));
    assert!(router.authorize(&change_request(Some(LAPTOP_KEY))).is_none());

    let reply = pipe.process_command("SET_API_KEY", &format!(r#"{{"key":"{NEW_KEY}"}}"#));
    assert!(reply.contains("\"ok\":true"), "{reply}");
    let list: serde_json::Value = serde_json::from_str(&pipe.process_command("API_KEYS", "")).unwrap();
    let keys = list["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["name"], "default");
    assert_eq!(store.registered().len(), 1);
    assert!(router.authorize(&change_request(Some(NEW_KEY))).is_none());
    assert_eq!(router.authorize(&change_request(Some(LAPTOP_KEY))).unwrap().status_code, 401);
}

#[test]
fn api_key_problem_rules() {
    assert_eq!(ApiKeySettings::problem(None).as_deref(), Some("give a key"));
    assert_eq!(ApiKeySettings::problem(Some("")).as_deref(), Some("give a key"));
    assert_eq!(
        ApiKeySettings::problem(Some("123456789012345")).as_deref(),
        Some("the key needs at least 16 characters")
    );
    assert!(ApiKeySettings::problem(Some("1234567890123456")).is_none());
    assert!(ApiKeySettings::problem(Some("has space 1234567890")).unwrap().contains("no spaces"));
    assert!(ApiKeySettings::problem(Some("tab\tkey-0123456789")).unwrap().contains("no spaces"));
    assert!(ApiKeySettings::problem(Some("caf\u{e9}-key-0123456789")).is_some());
}

#[test]
fn memory_key_store_round_trip() {
    let store = MemoryKeyStore::new();
    store.save_key(NEW_KEY).unwrap();
    assert_eq!(store.saved().as_deref(), Some(NEW_KEY));
    store.delete_key().unwrap();
    assert!(store.saved().is_none());
}

#[test]
fn dpapi_machine_scope_round_trip_and_file() {
    let plain = b"api-key-dpapi-round-trip";
    match ProtectedKeyStore::dpapi_protect(plain) {
        Ok(encrypted) => {
            assert_ne!(encrypted, plain);
            let decrypted = ProtectedKeyStore::dpapi_unprotect(&encrypted).unwrap();
            assert_eq!(decrypted, plain);
            assert!(ProtectedKeyStore::dpapi_unprotect(b"not dpapi data").is_err());

            let path = std::env::temp_dir().join(format!(
                "onl_apikey_dpapi_{}.protected",
                uuid::Uuid::new_v4()
            ));
            ProtectedKeyStore::save_dpapi_file(&path, "stored-key-0123456789").unwrap();
            assert_eq!(
                ProtectedKeyStore::load_dpapi_file(&path).as_deref(),
                Some("stored-key-0123456789")
            );
            assert!(ProtectedKeyStore::load_dpapi_file(&path.with_extension("missing")).is_none());
            let _ = std::fs::remove_file(&path);
        }
        Err(e) => {
            // DPAPI can be unavailable in constrained test contexts; ApiKeySettings is
            // injectable (MemoryKeyStore tested above).
            eprintln!("skipping DPAPI round-trip: {e}");
        }
    }
}

#[test]
fn credential_manager_round_trip_with_test_target() {
    let target = format!("OpenNetLimit/Test/{}", uuid::Uuid::new_v4());
    match ProtectedKeyStore::save_to_credential_manager(&target, NEW_KEY) {
        Ok(()) => {
            assert_eq!(
                ProtectedKeyStore::load_from_credential_manager(&target).as_deref(),
                Some(NEW_KEY)
            );
            ProtectedKeyStore::delete_from_credential_manager(&target).unwrap();
            assert!(ProtectedKeyStore::load_from_credential_manager(&target).is_none());
            ProtectedKeyStore::delete_from_credential_manager(&target).unwrap();
        }
        Err(e) => {
            eprintln!("skipping Credential Manager round-trip: {e}");
        }
    }
}
