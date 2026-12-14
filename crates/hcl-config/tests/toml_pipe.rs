#[derive(serde::Serialize, serde::Deserialize)]
struct S {
    socket: String,
}

#[test]
fn toml_preserves_windows_pipe_backslashes() {
    let value = r"\\.\pipe\hcl-test".to_string();
    let text = toml::to_string_pretty(&S {
        socket: value.clone(),
    })
    .unwrap();
    println!("SERIALIZED: {text:?}");
    let back: S = toml::from_str(&text).unwrap();
    assert_eq!(back.socket, value, "serialized as {text:?}");
}

#[test]
fn client_file_round_trips_the_socket() {
    use hcl_config::v2::ClientFile;

    let path =
        std::env::temp_dir().join(format!("hcl-client-roundtrip-{}.toml", std::process::id()));
    let socket = r"\\.\pipe\hcl-roundtrip".to_string();
    ClientFile {
        server: "https://127.0.0.1:1".to_string(),
        token: "token".to_string(),
        pin: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        client_id: Some("hcl-roundtrip".to_string()),
        provider: None,
        socket: Some(socket.clone()),
        renew_before_seconds: None,
        auto_renew: None,
        rearm_on_activity: None,
        cache_platform_secrets: None,
        platform_secrets: Vec::new(),
        log_level: None,
        log_file: None,
    }
    .save(&path)
    .expect("save");
    let raw = std::fs::read_to_string(&path).expect("read");
    println!("CLIENT FILE: {raw:?}");
    let back = ClientFile::load(&path).expect("load");
    let _ = std::fs::remove_file(&path);
    assert_eq!(back.socket, Some(socket), "file bytes: {raw:?}");
}
