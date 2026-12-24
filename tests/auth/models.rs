//! Models used with the tokens of the identity provider, and groups that it gives.
use super::*;

const API: &str = "api://burgonet";

struct Setup {
    provider: Arc<Provider>,
    gateway: Gateway,
}

fn setup(change: impl FnOnce(&mut Value)) -> Setup {
    let provider = Provider::start();
    let mut conf = with_oidc(&provider);
    conf["api_auth"] = json!({"audiences": [API]});
    conf["audit"] = json!({"content": "none"});
    let model = |name: &str, disabled: &str| {
        json!({"location": format!("/{name}"), "model_name": name, "parser": "openai",
            "proxy_pass": format!("{}/chat", provider.url), "disabled_groups": disabled})
    };
    conf["models"] = json!([model("open", ""), model("not-for-interns", "interns")]);
    change(&mut conf);
    let gateway = Gateway::start(conf);
    Setup { provider, gateway }
}

impl Setup {
    fn token(&self, claims: Value) -> String {
        let mut all = json!({"aud": API, "scope": "models"});
        all.as_object_mut().unwrap().extend(claims.as_object().unwrap().clone());
        self.provider.sign("JWT", all)
    }

    fn ask(&self, model: &str, token: &str) -> Response {
        let url = format!("http://127.0.0.1:{}/v1/chat/completions", self.gateway.port);
        let body = json!({"model": model, "messages": []});
        self.gateway.http.post(url).bearer_auth(token).json(&body).send().unwrap()
    }

    fn status(&self, model: &str, token: &str) -> u16 {
        self.ask(model, token).status().as_u16()
    }

    fn groups(&self) -> Value {
        let request = self.gateway.admin("GET", "/groups").bearer_auth(SECRET);
        request.send().unwrap().json().unwrap()
    }
}

fn from_provider(conf: &mut Value) {
    conf["admin_auth"]["oidc"]["groups_claim"] = json!("groups");
}

#[test]
fn tokens_of_the_provider_give_access_to_the_models() {
    let setup = setup(|_| {});
    let valid = setup.token(json!({}));
    assert_eq!(setup.status("open", &valid), 200);
    let url = format!("http://127.0.0.1:{}/open", setup.gateway.port);
    let native = setup.gateway.http.post(url).bearer_auth(&valid).json(&json!({}));
    assert_eq!(native.send().unwrap().status(), 200);

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    for claims in [
        json!({"aud": "api://other"}),
        json!({"aud": "gw"}),
        json!({"exp": now - 1}),
        json!({"iss": "https://other.example.eu"}),
        // An ID token
        json!({"scope": null}),
    ] {
        assert_eq!(setup.status("open", &setup.token(claims.clone())), 401, "{claims}");
    }
    let refused = setup.ask("open", &setup.token(json!({"groups": ["guests"]})));
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.json::<Value>().unwrap()["error"]["code"], "account_not_allowed");
    setup.provider.set(|b| b.signing = ("one", KEYS[1].clone()));
    assert_eq!(setup.status("open", &setup.token(json!({}))), 401, "forged");

    let log = setup.gateway.log();
    assert!(log.contains("Invalid token: audience \"api://other\""), "{log}");
    assert!(log.contains("Account refused: no role for user"), "{log}");
    assert!(!log.contains(&valid));
    // The groups of the token are not used unless the configuration says so.
    assert!(!setup.groups().to_string().contains("staff"));
}

#[test]
fn without_api_auth_only_the_tokens_of_the_gateway_are_accepted() {
    let setup = setup(|conf| {
        conf.as_object_mut().unwrap().remove("api_auth");
    });
    assert_eq!(setup.status("open", &setup.token(json!({}))), 401);
}

#[test]
fn the_models_wait_for_the_provider() {
    let setup = setup(|_| {});
    setup.provider.set(|b| b.issuer = Some("https://other.example.eu".to_owned()));
    assert_eq!(setup.status("open", &setup.token(json!({}))), 503);
}

#[test]
fn groups_of_the_provider_apply_to_all_the_tokens_of_a_user() {
    let setup = setup(from_provider);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let interns = json!(["staff", "interns"]);
    let is_allowed = |token: &str| setup.status("not-for-interns", token) == 200;

    // The login is enough: a token of the gateway doesn't give other rights.
    let bob = setup.gateway.login_as(&setup.provider, json!({"groups": interns}));
    assert_eq!(setup.gateway.browse(&bob, "POST", "/tokens"), 200);
    setup.provider.set(|_| {});
    assert_eq!(setup.status("open", TOKEN), 200);
    assert!(!is_allowed(TOKEN));
    assert_eq!(
        setup.groups().as_array().unwrap().iter().find(|user| user["user"] == "bob").unwrap(),
        &json!({"user": "bob", "groups": [], "identity_provider_groups": ["interns", "staff"]})
    );

    // Bob is no longer an intern: known with the next token, not lost with an old one.
    let previous = setup.token(json!({"groups": interns, "iat": now}));
    assert!(is_allowed(&setup.token(json!({"iat": now + 60}))));
    assert!(is_allowed(TOKEN));
    assert!(is_allowed(&previous));
    // Then an intern again
    assert!(!is_allowed(&setup.token(json!({"groups": interns, "iat": now + 120}))));
    assert!(!is_allowed(TOKEN));

    // Those of the gateway are added.
    let groups = json!({"groups": {"carol": ["interns"]}});
    let request = setup.gateway.admin("POST", "/groups").bearer_auth(SECRET).json(&groups);
    assert_eq!(request.send().unwrap().status(), 200);
    assert!(!is_allowed(&setup.token(json!({"preferred_username": "carol"}))));

    // A list that is missing could hide a group.
    let entra = json!({"groups": null, "roles": ["staff"], "_claim_names": {"groups": "src1"}});
    assert_eq!(setup.status("open", &setup.token(entra)), 403);
}
