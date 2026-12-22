//! Canonical web security vulnerability taxonomy (`BugClass`), endpoint-to-bug
//! heuristic mapper, and per-target endpoint × bug-class `TargetTestMatrix`.
//!
//! Designed strictly for authorized defensive security assessments and triage
//! coverage tracking (no exploit payloads).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// High-level grouping matching the 8 standard OWASP / bug bounty categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BugCategory {
    Injection,
    AccessControl,
    AuthAndSession,
    ServerSideAndFiles,
    HttpAndCaching,
    ClientSide,
    BusinessLogicAndRace,
    ApiAndModernStack,
}

impl BugCategory {
    pub const ALL: [Self; 8] = [
        Self::Injection,
        Self::AccessControl,
        Self::AuthAndSession,
        Self::ServerSideAndFiles,
        Self::HttpAndCaching,
        Self::ClientSide,
        Self::BusinessLogicAndRace,
        Self::ApiAndModernStack,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Injection => "injection",
            Self::AccessControl => "access_control",
            Self::AuthAndSession => "auth_and_session",
            Self::ServerSideAndFiles => "server_side_and_files",
            Self::HttpAndCaching => "http_and_caching",
            Self::ClientSide => "client_side",
            Self::BusinessLogicAndRace => "business_logic_and_race",
            Self::ApiAndModernStack => "api_and_modern_stack",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Injection => "Injection",
            Self::AccessControl => "Broken Access Control & Authorization",
            Self::AuthAndSession => "Authentication & Session Management",
            Self::ServerSideAndFiles => "Server-Side Vulnerabilities & File Handling",
            Self::HttpAndCaching => "HTTP Protocol, Smuggling & Caching",
            Self::ClientSide => "Client-Side & Browser Attacks",
            Self::BusinessLogicAndRace => "Business Logic, Price Manipulation & Concurrency",
            Self::ApiAndModernStack => "API, Mobile Backend & Modern Stack",
        }
    }
}

/// Complete catalog of web vulnerability classes tracked in Kibo's Test Matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BugClass {
    // 1. Injection
    Sqli,
    NoSqli,
    XssReflected,
    XssStored,
    XssDom,
    XssBlind,
    XssSelf,
    XssMutation,
    Ssti,
    CommandInjection,
    CodeInjection,
    LdapXpathCrlfInjection,
    GraphqlInjection,

    // 2. Broken Access Control & Authorization
    IdorBola,
    Bfla,
    PrivEscHorizontal,
    PrivEscVertical,
    MassAssignmentBopla,
    ForcedBrowsing,
    MultiTenantBypass,
    CorsMisconfig,

    // 3. Authentication & Session Management
    AuthBypass,
    BrokenSession,
    JwtVulnerabilities,
    OauthSsoFlaws,
    MfaBypass,
    PasswordResetFlaws,
    AccountTakeover,

    // 4. Server-Side & File Handling
    Rce,
    Ssrf,
    PathTraversal,
    FileUpload,
    InsecureDeserialization,
    Xxe,
    PrototypePollution,

    // 5. HTTP Protocol, Smuggling & Caching
    HttpRequestSmuggling,
    WebCachePoisoning,
    WebCacheDeception,
    HostHeaderAttacks,
    Hpp,

    // 6. Client-Side & Browser Attacks
    Csrf,
    Clickjacking,
    OpenRedirect,
    DomClobbering,
    PostMessageFlaws,
    Cswsh,
    DanglingMarkupCss,

    // 7. Business Logic, Price Manipulation & Concurrency
    RaceCondition,
    PriceManipulation,
    QuantityTampering,
    CurrencyConfusion,
    RoundingAbuse,
    CouponAbuse,
    RefundCashbackAbuse,
    DoubleSpending,
    WorkflowSkip,
    OrderOfOperations,
    TransactionReplay,
    QuotaTierBypass,
    ClientSideTrust,
    AccountLifecycleFlaws,
    FeatureInteraction,
    TimezoneManipulation,
    OracleAbuse,
    RateLimitBypass,
    InfoDisclosure,

    // 8. API, Mobile Backend & Modern Stack
    ExcessiveDataExposure,
    ImproperAssetsManagement,
    ReDos,
    KnownCveSupplyChain,
    SubdomainTakeover,
    CryptoFailures,
}

/// Metadata descriptor for one [`BugClass`].
#[derive(Clone, Copy, Debug)]
pub struct BugDescriptor {
    pub class: BugClass,
    pub id: &'static str,
    pub label: &'static str,
    pub category: BugCategory,
    pub variants: &'static [&'static str],
    pub recommended_tool: &'static str,
}

macro_rules! bug_desc {
    ($class:expr, $id:expr, $label:expr, $cat:expr, $tool:expr, [$($var:expr),* $(,)?]) => {
        BugDescriptor {
            class: $class,
            id: $id,
            label: $label,
            category: $cat,
            variants: &[$($var),*],
            recommended_tool: $tool,
        }
    };
}

use BugCategory as C;
use BugClass as B;

pub const BUG_CATALOG: &[BugDescriptor] = &[
    // 1. Injection
    bug_desc!(
        B::Sqli,
        "sqli",
        "SQL Injection (SQLi)",
        C::Injection,
        "Active Scanner + Intruder + Repeater",
        [
            "Error-based",
            "Union-based",
            "Boolean-blind",
            "Time-based blind",
            "Out-of-band (OOB)",
            "Second-order SQLi"
        ]
    ),
    bug_desc!(
        B::NoSqli,
        "nosqli",
        "NoSQL Injection",
        C::Injection,
        "Repeater + Intruder",
        ["Operator injection ($ne, $gt, $regex)", "JS execution ($where)"]
    ),
    bug_desc!(
        B::XssReflected,
        "xss_reflected",
        "Reflected XSS",
        C::Injection,
        "Active Scanner + Repeater",
        ["HTML context", "Attribute context", "JS context", "URL reflection"]
    ),
    bug_desc!(
        B::XssStored,
        "xss_stored",
        "Stored / Persistent XSS",
        C::Injection,
        "Repeater + Collaborator",
        ["Profile/comment persistence", "Rich text/Markdown", "Admin panel view"]
    ),
    bug_desc!(
        B::XssDom,
        "xss_dom",
        "DOM-based XSS",
        C::Injection,
        "Repeater + Site Map JS review",
        ["DOM sinks (innerHTML/eval)", "location.hash/search source"]
    ),
    bug_desc!(
        B::XssBlind,
        "xss_blind",
        "Blind XSS",
        C::Injection,
        "Collaborator + Repeater",
        ["Admin/support ticket queue", "Logs/User-Agent", "Contact forms"]
    ),
    bug_desc!(
        B::XssSelf,
        "xss_self",
        "Self-XSS (chainable)",
        C::Injection,
        "Repeater",
        ["Local-only reflection", "CSRF/session chain"]
    ),
    bug_desc!(
        B::XssMutation,
        "xss_mutation",
        "Mutation XSS (mXSS)",
        C::Injection,
        "Repeater",
        ["Sanitizer bypass", "SVG/MathML namespace mutation"]
    ),
    bug_desc!(
        B::Ssti,
        "ssti",
        "Server-Side Template Injection (SSTI)",
        C::Injection,
        "Active Scanner + Repeater + Intruder",
        ["Jinja2", "Twig", "Freemarker", "Velocity", "Pebble", "Handlebars", "EJS", "ERB"]
    ),
    bug_desc!(
        B::CommandInjection,
        "command_injection",
        "Command / OS Injection",
        C::Injection,
        "Active Scanner + Collaborator + Intruder",
        ["Direct output", "Blind time-based", "Out-of-band (DNS/HTTP)"]
    ),
    bug_desc!(
        B::CodeInjection,
        "code_injection",
        "Code / Eval / EL Injection",
        C::Injection,
        "Repeater + Collaborator",
        ["PHP eval", "Python exec", "JS eval/vm", "Expression Language (EL/OGNL/SpEL)"]
    ),
    bug_desc!(
        B::LdapXpathCrlfInjection,
        "ldap_xpath_crlf",
        "LDAP / XPath / CRLF / Header Injection",
        C::Injection,
        "Repeater + Intruder",
        ["LDAP filter", "XPath query", "Email header injection", "HTTP response splitting", "Log injection"]
    ),
    bug_desc!(
        B::GraphqlInjection,
        "graphql_injection",
        "GraphQL / Query Injection",
        C::Injection,
        "Repeater + Intruder",
        ["Alias batching", "Introspection leak", "Nested query DoS", "Field suggestion"]
    ),
    // 2. Broken Access Control
    bug_desc!(
        B::IdorBola,
        "idor_bola",
        "IDOR / BOLA",
        C::AccessControl,
        "Repeater + Comparer",
        ["Predictable ID", "UUID leak", "HPP/method override", "Batch/GraphQL ID swap"]
    ),
    bug_desc!(
        B::Bfla,
        "bfla",
        "Broken Function Level Authorization (BFLA)",
        C::AccessControl,
        "Repeater + Comparer",
        ["Admin endpoint accessed by normal user", "HTTP method verb swap"]
    ),
    bug_desc!(
        B::PrivEscHorizontal,
        "privesc_horizontal",
        "Horizontal Privilege Escalation",
        C::AccessControl,
        "Repeater + Comparer",
        ["User A accesses/modifies User B resources"]
    ),
    bug_desc!(
        B::PrivEscVertical,
        "privesc_vertical",
        "Vertical Privilege Escalation",
        C::AccessControl,
        "Repeater + Comparer",
        ["User gains admin/staff capabilities"]
    ),
    bug_desc!(
        B::MassAssignmentBopla,
        "mass_assignment",
        "Mass Assignment / BOPLA",
        C::AccessControl,
        "Repeater + Intruder",
        ["role", "isAdmin", "balance", "verified", "status override"]
    ),
    bug_desc!(
        B::ForcedBrowsing,
        "forced_browsing",
        "Forced Browsing / Missing Auth",
        C::AccessControl,
        "Active Scanner + Intruder",
        ["Internal/backup/debug endpoints without auth"]
    ),
    bug_desc!(
        B::MultiTenantBypass,
        "multi_tenant_bypass",
        "Multi-Tenant Isolation Bypass",
        C::AccessControl,
        "Repeater + Comparer",
        ["Cross-org/tenant header or ID leakage"]
    ),
    bug_desc!(
        B::CorsMisconfig,
        "cors_misconfig",
        "CORS Misconfiguration",
        C::AccessControl,
        "Active Scanner + Repeater",
        ["Origin reflected + credentials", "null origin", "Regex prefix/suffix bypass"]
    ),
    // 3. Auth & Session
    bug_desc!(
        B::AuthBypass,
        "auth_bypass",
        "Authentication Bypass",
        C::AuthAndSession,
        "Repeater + Intruder",
        ["Default creds", "SQLi login", "Logic flaw", "X-Forwarded-For / X-Original-URL"]
    ),
    bug_desc!(
        B::BrokenSession,
        "broken_session",
        "Broken Session Management",
        C::AuthAndSession,
        "Sequencer + Repeater",
        ["Session fixation", "Predictable session ID", "Missing HttpOnly/Secure/SameSite", "Not invalidated on logout"]
    ),
    bug_desc!(
        B::JwtVulnerabilities,
        "jwt_vulnerabilities",
        "JWT Vulnerabilities",
        C::AuthAndSession,
        "Decoder (jwt) + Repeater + Sequencer",
        ["alg: none", "Weak secret", "RS256->HS256 confusion", "kid/jku/x5u injection", "Missing sig/exp check"]
    ),
    bug_desc!(
        B::OauthSsoFlaws,
        "oauth_sso_flaws",
        "OAuth / SSO Flaws",
        C::AuthAndSession,
        "Repeater + Collaborator",
        ["Missing/weak state (CSRF)", "Open redirect_uri", "Token leak via Referer", "Pre-account takeover"]
    ),
    bug_desc!(
        B::MfaBypass,
        "mfa_bypass",
        "2FA / MFA Bypass",
        C::AuthAndSession,
        "Intruder + Repeater",
        ["OTP brute-force", "Missing rate limit", "Response manipulation", "Backup code flaw", "Step skip"]
    ),
    bug_desc!(
        B::PasswordResetFlaws,
        "password_reset_flaws",
        "Password Reset Flaws",
        C::AuthAndSession,
        "Repeater + Sequencer + Collaborator",
        ["Host header poisoning", "Predictable/reusable token", "Token leak", "Weak expiration"]
    ),
    bug_desc!(
        B::AccountTakeover,
        "account_takeover",
        "Account Takeover (ATO)",
        C::AuthAndSession,
        "Repeater + Comparer",
        ["Reset/OAuth/email-change/CSRF chain"]
    ),
    // 4. Server-Side & File Handling
    bug_desc!(
        B::Rce,
        "rce",
        "Remote Code Execution (RCE)",
        C::ServerSideAndFiles,
        "Active Scanner + Collaborator + Repeater",
        ["Command injection", "Deserialization", "SSTI", "File upload", "Known CVE"]
    ),
    bug_desc!(
        B::Ssrf,
        "ssrf",
        "Server-Side Request Forgery (SSRF)",
        C::ServerSideAndFiles,
        "Active Scanner + Collaborator + Repeater",
        ["Basic", "Blind (OOB)", "IP/redirect/DNS rebinding bypass", "Cloud metadata 169.254.169.254"]
    ),
    bug_desc!(
        B::PathTraversal,
        "path_traversal",
        "Path Traversal / LFI / RFI / Zip Slip",
        C::ServerSideAndFiles,
        "Active Scanner + Intruder + Repeater",
        ["../", "URL/double-encoding", "Null byte", "LFI", "RFI", "Zip Slip"]
    ),
    bug_desc!(
        B::FileUpload,
        "file_upload",
        "File Upload Vulnerabilities",
        C::ServerSideAndFiles,
        "Repeater + Intruder",
        ["Extension/MIME bypass", "Polyglot file", "SVG XSS", "Filename traversal", "Config overwrite (.htaccess)"]
    ),
    bug_desc!(
        B::InsecureDeserialization,
        "insecure_deserialization",
        "Insecure Deserialization",
        C::ServerSideAndFiles,
        "Decoder + Repeater + Collaborator",
        ["Java", "PHP unserialize", "Python pickle", ".NET", "Node node-serialize"]
    ),
    bug_desc!(
        B::Xxe,
        "xxe",
        "XML External Entity (XXE)",
        C::ServerSideAndFiles,
        "Repeater + Collaborator",
        ["File read", "SSRF via XML", "Blind OOB XXE", "Billion Laughs DoS"]
    ),
    bug_desc!(
        B::PrototypePollution,
        "prototype_pollution",
        "Prototype Pollution",
        C::ServerSideAndFiles,
        "Repeater + Intruder",
        ["Server-side Node.js (RCE/DoS)", "Client-side (DOM XSS)"]
    ),
    // 5. HTTP Protocol, Smuggling & Caching
    bug_desc!(
        B::HttpRequestSmuggling,
        "http_request_smuggling",
        "HTTP Request Smuggling",
        C::HttpAndCaching,
        "Repeater (HTTP/1 & HTTP/2 raw)",
        ["CL.TE", "TE.CL", "TE.TE", "H2.CL", "H2.TE"]
    ),
    bug_desc!(
        B::WebCachePoisoning,
        "web_cache_poisoning",
        "Web Cache Poisoning",
        C::HttpAndCaching,
        "Repeater + Comparer",
        ["Unkeyed header", "Unkeyed query/cookie", "Cache XSS/DoS"]
    ),
    bug_desc!(
        B::WebCacheDeception,
        "web_cache_deception",
        "Web Cache Deception",
        C::HttpAndCaching,
        "Repeater + Comparer",
        ["Static extension confusion (.css/.js)", "Delimiter/path normalization"]
    ),
    bug_desc!(
        B::HostHeaderAttacks,
        "host_header_attacks",
        "Host Header Attacks",
        C::HttpAndCaching,
        "Repeater + Collaborator",
        ["Password reset poisoning", "Cache poisoning", "SSRF routing"]
    ),
    bug_desc!(
        B::Hpp,
        "hpp",
        "HTTP Parameter Pollution (HPP)",
        C::HttpAndCaching,
        "Repeater + Intruder",
        ["Duplicate parameter validation/WAF bypass"]
    ),
    // 6. Client-Side & Browser Attacks
    bug_desc!(
        B::Csrf,
        "csrf",
        "Cross-Site Request Forgery (CSRF)",
        C::ClientSide,
        "Repeater",
        ["Missing token", "Token bypass", "SameSite flaw", "JSON/CORS CSRF"]
    ),
    bug_desc!(
        B::Clickjacking,
        "clickjacking",
        "Clickjacking (UI Redressing)",
        C::ClientSide,
        "Active Scanner",
        ["Missing X-Frame-Options", "Missing CSP frame-ancestors"]
    ),
    bug_desc!(
        B::OpenRedirect,
        "open_redirect",
        "Open Redirect",
        C::ClientSide,
        "Active Scanner + Repeater",
        ["Direct URL redirect", "Whitelist bypass (@, \\, //)", "OAuth/SSRF chain"]
    ),
    bug_desc!(
        B::DomClobbering,
        "dom_clobbering",
        "DOM Clobbering",
        C::ClientSide,
        "Repeater + Site Map JS review",
        ["Global JS variable overwrite via HTML injection"]
    ),
    bug_desc!(
        B::PostMessageFlaws,
        "postmessage_flaws",
        "Cross-Origin / postMessage Flaws",
        C::ClientSide,
        "Site Map JS review + Repeater",
        ["Missing origin validation", "DOM XSS via postMessage"]
    ),
    bug_desc!(
        B::Cswsh,
        "cswsh",
        "Cross-Site WebSocket Hijacking (CSWSH)",
        C::ClientSide,
        "Repeater (WebSocket)",
        ["Missing Origin check on WebSocket handshake"]
    ),
    bug_desc!(
        B::DanglingMarkupCss,
        "dangling_markup_css",
        "Dangling Markup / CSS Injection",
        C::ClientSide,
        "Repeater",
        ["CSRF token/data exfiltration without JS"]
    ),
    // 7. Business Logic, Price Manipulation & Concurrency
    bug_desc!(
        B::RaceCondition,
        "race_condition",
        "Race Condition (Limit Overrun / TOCTOU)",
        C::BusinessLogicAndRace,
        "Repeater (Single-Packet H2 / Last-Byte H1)",
        ["Coupon reuse", "Balance/withdraw overrun", "Vote/limit overrun", "TOCTOU"]
    ),
    bug_desc!(
        B::PriceManipulation,
        "price_manipulation",
        "Price & Financial Tampering",
        C::BusinessLogicAndRace,
        "Repeater + Intruder",
        ["price", "unit_price", "amount", "subtotal", "tax", "shipping_fee tampering"]
    ),
    bug_desc!(
        B::QuantityTampering,
        "quantity_tampering",
        "Quantity Negative / Zero / Decimal Abuse",
        C::BusinessLogicAndRace,
        "Repeater + Intruder",
        ["Negative qty (-1)", "Fractional qty (0.001)", "Integer overflow/underflow"]
    ),
    bug_desc!(
        B::CurrencyConfusion,
        "currency_confusion",
        "Currency Confusion / Mismatch",
        C::BusinessLogicAndRace,
        "Repeater + Comparer",
        ["Paying weak currency credited as strong currency"]
    ),
    bug_desc!(
        B::RoundingAbuse,
        "rounding_abuse",
        "Rounding / Precision Abuse",
        C::BusinessLogicAndRace,
        "Repeater + Intruder",
        ["Split orders to exploit tax/discount rounding"]
    ),
    bug_desc!(
        B::CouponAbuse,
        "coupon_abuse",
        "Discount / Coupon Stacking & Abuse",
        C::BusinessLogicAndRace,
        "Repeater (Single-Packet H2) + Intruder",
        ["Reuse single coupon", "Expired/foreign coupon", "Exclusive stacking", "discount_percent tampering"]
    ),
    bug_desc!(
        B::RefundCashbackAbuse,
        "refund_cashback_abuse",
        "Refund / Cashback / Referral Abuse",
        C::BusinessLogicAndRace,
        "Repeater + Comparer",
        ["Claim bonus then cancel/refund without clawback"]
    ),
    bug_desc!(
        B::DoubleSpending,
        "double_spending",
        "Double Spending / Negative Transfer",
        C::BusinessLogicAndRace,
        "Repeater (Single-Packet H2)",
        ["Negative transfer (-100)", "Concurrent withdraw/transfer"]
    ),
    bug_desc!(
        B::WorkflowSkip,
        "workflow_skip",
        "Workflow / State-Machine Step Skipping",
        C::BusinessLogicAndRace,
        "Repeater + Comparer",
        ["Skip checkout/payment step", "Force status pending->paid/approved"]
    ),
    bug_desc!(
        B::OrderOfOperations,
        "order_of_operations",
        "Order-of-Operations Flaw",
        C::BusinessLogicAndRace,
        "Repeater",
        ["Modify cart after payment intent created before confirmation"]
    ),
    bug_desc!(
        B::TransactionReplay,
        "transaction_replay",
        "Transaction / Signed Callback Replay",
        C::BusinessLogicAndRace,
        "Repeater",
        ["Replay valid webhook/payment token for another order"]
    ),
    bug_desc!(
        B::QuotaTierBypass,
        "quota_tier_bypass",
        "Feature / Tier Quota Limit Bypass",
        C::BusinessLogicAndRace,
        "Repeater + Intruder",
        ["Bypass free plan API/upload/seats/trial limits"]
    ),
    bug_desc!(
        B::ClientSideTrust,
        "client_side_trust",
        "Excessive Trust on Client-Side Checks",
        C::BusinessLogicAndRace,
        "Repeater + Site Map JS review",
        ["Age/role/balance/price enforced only in JS"]
    ),
    bug_desc!(
        B::AccountLifecycleFlaws,
        "account_lifecycle_flaws",
        "Account Lifecycle Flaws",
        C::BusinessLogicAndRace,
        "Repeater",
        ["Email change without re-verification", "Delete & re-register resets limits/ban"]
    ),
    bug_desc!(
        B::FeatureInteraction,
        "feature_interaction",
        "Unintended Feature Interaction",
        C::BusinessLogicAndRace,
        "Repeater + Comparer",
        ["Chaining draft/export/invite to bypass privacy or moderation"]
    ),
    bug_desc!(
        B::TimezoneManipulation,
        "timezone_manipulation",
        "Time / Timezone Manipulation",
        C::BusinessLogicAndRace,
        "Repeater",
        ["Extend promo/expiry/deadline via client timezone or clock skew"]
    ),
    bug_desc!(
        B::OracleAbuse,
        "oracle_abuse",
        "Enumeration & Oracle Abuse",
        C::BusinessLogicAndRace,
        "Intruder + Comparer",
        ["Error/timing/length oracle for email, coupon, balance, or transaction ID"]
    ),
    bug_desc!(
        B::RateLimitBypass,
        "rate_limit_bypass",
        "Rate Limit / Brute-Force Bypass",
        C::BusinessLogicAndRace,
        "Intruder + Repeater",
        ["IP header spoof", "Case/slash/Unicode path variant", "Alternate endpoint"]
    ),
    bug_desc!(
        B::InfoDisclosure,
        "info_disclosure",
        "Improper Error Handling & Info Disclosure",
        C::BusinessLogicAndRace,
        "Active Scanner + Site Map JS review",
        ["Stack trace", ".env/.git/backup leak", "Hardcoded JS API key", "Verbose error"]
    ),
    // 8. API, Mobile Backend & Modern Stack
    bug_desc!(
        B::ExcessiveDataExposure,
        "excessive_data_exposure",
        "Excessive Data Exposure",
        C::ApiAndModernStack,
        "Repeater + Organizer",
        ["API leaks PII/hashes/internal tokens hidden in UI"]
    ),
    bug_desc!(
        B::ImproperAssetsManagement,
        "improper_assets_management",
        "Improper Assets Management",
        C::ApiAndModernStack,
        "Active Scanner + Site Map",
        ["Shadow API", "Old version (v1 vs v2)", "Public staging/debug endpoint"]
    ),
    bug_desc!(
        B::ReDos,
        "redos",
        "Regular Expression DoS (ReDoS)",
        C::ApiAndModernStack,
        "Repeater (timing check)",
        ["Catastrophic backtracking on user input"]
    ),
    bug_desc!(
        B::KnownCveSupplyChain,
        "known_cve_supply_chain",
        "Dependency / Supply Chain & Known CVEs",
        C::ApiAndModernStack,
        "Active Scanner + Site Map JS review",
        ["Outdated framework/library versions with public CVEs"]
    ),
    bug_desc!(
        B::SubdomainTakeover,
        "subdomain_takeover",
        "Subdomain Takeover",
        C::ApiAndModernStack,
        "Recon + Site Map",
        ["Dangling CNAME to unclaimed cloud/SaaS service"]
    ),
    bug_desc!(
        B::CryptoFailures,
        "crypto_failures",
        "Cryptographic Failures",
        C::ApiAndModernStack,
        "Sequencer + Decoder",
        ["Weak hash (MD5/SHA1 unsalted)", "Hardcoded key/IV", "Weak PRNG for token/OTP"]
    ),
];

impl BugClass {
    pub fn descriptor(self) -> &'static BugDescriptor {
        BUG_CATALOG
            .iter()
            .find(|d| d.class == self)
            .unwrap_or(&BUG_CATALOG[0])
    }

    pub fn id(self) -> &'static str {
        self.descriptor().id
    }

    pub fn label(self) -> &'static str {
        self.descriptor().label
    }

    pub fn category(self) -> BugCategory {
        self.descriptor().category
    }

    pub fn from_id(raw: &str) -> Option<Self> {
        let key = raw.trim().to_ascii_lowercase();
        BUG_CATALOG
            .iter()
            .find(|d| d.id == key || d.label.eq_ignore_ascii_case(&key))
            .map(|d| d.class)
    }
}

/// Suggest candidate [`BugClass`]es for an observed endpoint based on method,
/// path, query string, and optional content type.
pub fn suggest_bug_classes(
    method: &str,
    path: &str,
    query: &str,
    content_type: Option<&str>,
) -> Vec<BugClass> {
    let m = method.trim().to_ascii_uppercase();
    let lower_path = path.to_ascii_lowercase();
    let lower_query = query.to_ascii_lowercase();
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let mut out = Vec::new();
    let push = |out: &mut Vec<BugClass>, b: BugClass| {
        if !out.contains(&b) {
            out.push(b);
        }
    };
    let has = |needle: &str| lower_path.contains(needle) || lower_query.contains(needle);
    let state_changing = matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

    // Auth / session / account flows
    if has("login") || has("signin") || has("auth") || has("sso") || has("oauth") {
        push(&mut out, B::AuthBypass);
        push(&mut out, B::BrokenSession);
        push(&mut out, B::JwtVulnerabilities);
        push(&mut out, B::OauthSsoFlaws);
        push(&mut out, B::RateLimitBypass);
        push(&mut out, B::NoSqli);
        push(&mut out, B::Sqli);
    }
    if has("2fa") || has("mfa") || has("otp") || has("totp") || has("verify") {
        push(&mut out, B::MfaBypass);
        push(&mut out, B::RateLimitBypass);
        push(&mut out, B::WorkflowSkip);
        push(&mut out, B::CryptoFailures);
    }
    if has("reset") || has("forgot") || has("password") {
        push(&mut out, B::PasswordResetFlaws);
        push(&mut out, B::HostHeaderAttacks);
        push(&mut out, B::AccountTakeover);
        push(&mut out, B::RateLimitBypass);
    }
    if has("account") || has("register") || has("signup") || has("invite") || has("email") {
        push(&mut out, B::AccountLifecycleFlaws);
        push(&mut out, B::AccountTakeover);
        push(&mut out, B::MassAssignmentBopla);
        push(&mut out, B::OracleAbuse);
    }

    // Financial, checkout, wallet, coupon & business logic
    if has("checkout")
        || has("cart")
        || has("order")
        || has("pay")
        || has("invoice")
        || has("price")
        || has("billing")
        || has("subscri")
    {
        push(&mut out, B::PriceManipulation);
        push(&mut out, B::QuantityTampering);
        push(&mut out, B::CurrencyConfusion);
        push(&mut out, B::RoundingAbuse);
        push(&mut out, B::WorkflowSkip);
        push(&mut out, B::OrderOfOperations);
        push(&mut out, B::TransactionReplay);
        push(&mut out, B::RaceCondition);
        push(&mut out, B::ClientSideTrust);
    }
    if has("coupon") || has("promo") || has("discount") || has("voucher") || has("gift") {
        push(&mut out, B::CouponAbuse);
        push(&mut out, B::RaceCondition);
        push(&mut out, B::OracleAbuse);
        push(&mut out, B::TimezoneManipulation);
    }
    if has("wallet") || has("transfer") || has("withdraw") || has("refund") || has("cashback")
        || has("credit") || has("balance") || has("referral")
    {
        push(&mut out, B::DoubleSpending);
        push(&mut out, B::RefundCashbackAbuse);
        push(&mut out, B::RaceCondition);
        push(&mut out, B::QuantityTampering);
        push(&mut out, B::PriceManipulation);
    }
    if has("quota") || has("limit") || has("plan") || has("tier") || has("trial") {
        push(&mut out, B::QuotaTierBypass);
        push(&mut out, B::RaceCondition);
        push(&mut out, B::MassAssignmentBopla);
    }

    // Files / XML / templates / URL fetching
    if has("upload") || has("file") || has("avatar") || has("attachment") || has("import")
        || ct.contains("multipart/")
    {
        push(&mut out, B::FileUpload);
        push(&mut out, B::PathTraversal);
        push(&mut out, B::Xxe);
        push(&mut out, B::XssStored);
        push(&mut out, B::Rce);
    }
    if has("download") || has("export") || has("doc") || has("pdf") || has("template")
        || has("render") || has("preview") || has("report")
    {
        push(&mut out, B::PathTraversal);
        push(&mut out, B::Ssti);
        push(&mut out, B::Ssrf);
        push(&mut out, B::FeatureInteraction);
    }
    if has("url=") || has("redirect") || has("next=") || has("return=") || has("callback")
        || has("webhook") || has("fetch") || has("proxy") || has("image")
    {
        push(&mut out, B::Ssrf);
        push(&mut out, B::OpenRedirect);
        push(&mut out, B::TransactionReplay);
    }
    if ct.contains("xml") || has(".xml") || has("soap") || has("svg") {
        push(&mut out, B::Xxe);
        push(&mut out, B::XssStored);
    }

    // API / GraphQL / Admin / Object IDs
    if has("graphql") || has("gql") {
        push(&mut out, B::GraphqlInjection);
        push(&mut out, B::IdorBola);
        push(&mut out, B::Bfla);
        push(&mut out, B::MassAssignmentBopla);
        push(&mut out, B::ExcessiveDataExposure);
    }
    if has("admin") || has("internal") || has("debug") || has("config") || has("staff")
        || has("role") || has("manage")
    {
        push(&mut out, B::Bfla);
        push(&mut out, B::PrivEscVertical);
        push(&mut out, B::ForcedBrowsing);
        push(&mut out, B::InfoDisclosure);
    }
    if has("/api/") || has("/v1/") || has("/v2/") || has("/v3/") || ct.contains("json") {
        push(&mut out, B::IdorBola);
        push(&mut out, B::PrivEscHorizontal);
        push(&mut out, B::MultiTenantBypass);
        push(&mut out, B::MassAssignmentBopla);
        push(&mut out, B::ExcessiveDataExposure);
        push(&mut out, B::ImproperAssetsManagement);
        push(&mut out, B::CorsMisconfig);
    }
    if has("ws") || has("socket") {
        push(&mut out, B::Cswsh);
    }
    if has("search") || has("query") || has("filter") || has("sort") || has("q=") {
        push(&mut out, B::Sqli);
        push(&mut out, B::NoSqli);
        push(&mut out, B::XssReflected);
        push(&mut out, B::ReDos);
        push(&mut out, B::Hpp);
    }
    if has("comment") || has("post") || has("bio") || has("profile") || has("message")
        || has("ticket") || has("feedback")
    {
        push(&mut out, B::XssStored);
        push(&mut out, B::XssBlind);
        push(&mut out, B::Ssti);
        push(&mut out, B::DomClobbering);
        push(&mut out, B::DanglingMarkupCss);
    }
    if state_changing {
        push(&mut out, B::Csrf);
        push(&mut out, B::MassAssignmentBopla);
        push(&mut out, B::RaceCondition);
    }
    if out.is_empty() {
        push(&mut out, B::IdorBola);
        push(&mut out, B::XssReflected);
        push(&mut out, B::InfoDisclosure);
        push(&mut out, B::WebCachePoisoning);
        push(&mut out, B::WebCacheDeception);
    }
    // Always consider subtle cross-cutting checks if path looks parameterized.
    if lower_path.contains('{')
        || lower_path.contains(':')
        || lower_query.contains("id=")
        || lower_path.split('/').any(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        push(&mut out, B::IdorBola);
        push(&mut out, B::PrivEscHorizontal);
    }
    out
}

/// Testing status for one `(endpoint, BugClass)` matrix cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    #[default]
    NotTested,
    Testing,
    Refuted,
    Vuln,
    Skipped,
}

impl TestStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotTested => "not_tested",
            Self::Testing => "testing",
            Self::Refuted => "refuted",
            Self::Vuln => "vuln",
            Self::Skipped => "skipped",
        }
    }

    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "not_tested" | "untested" | "todo" | "pending" => Some(Self::NotTested),
            "testing" | "in_progress" => Some(Self::Testing),
            "refuted" | "not_vuln" | "clean" | "negative" => Some(Self::Refuted),
            "vuln" | "vulnerable" | "confirmed" | "supported" => Some(Self::Vuln),
            "skipped" | "n/a" | "na" => Some(Self::Skipped),
            _ => None,
        }
    }
}

/// Identity perspective used for systematic multi-account authorization tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestIdentity {
    OwnerA,
    OtherB,
    Anonymous,
    Admin,
}

impl TestIdentity {
    pub const REQUIRED_THREE: [Self; 3] = [Self::OwnerA, Self::OtherB, Self::Anonymous];

    pub const fn label(self) -> &'static str {
        match self {
            Self::OwnerA => "owner_a",
            Self::OtherB => "other_b",
            Self::Anonymous => "anonymous",
            Self::Admin => "admin",
        }
    }

    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner_a" | "user_a" | "a" | "owner" => Some(Self::OwnerA),
            "other_b" | "user_b" | "b" | "other" | "tenant_b" => Some(Self::OtherB),
            "anonymous" | "anon" | "unauth" | "unauthenticated" => Some(Self::Anonymous),
            "admin" | "staff" | "privileged" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Raise-only minimum severity floor per [`BugClass`] (matching OWASP / OpenHack
/// `severity.py` discipline so models cannot downgrade high-impact bugs).
pub fn min_severity_for(bug_class: BugClass) -> super::findings::KiboSeverity {
    use super::findings::KiboSeverity as S;
    match bug_class {
        B::Rce
        | B::CommandInjection
        | B::CodeInjection
        | B::InsecureDeserialization
        | B::Sqli
        | B::NoSqli
        | B::Ssti
        | B::AuthBypass
        | B::AccountTakeover
        | B::MultiTenantBypass
        | B::DoubleSpending => S::Critical,

        B::IdorBola
        | B::Bfla
        | B::PrivEscHorizontal
        | B::PrivEscVertical
        | B::MassAssignmentBopla
        | B::JwtVulnerabilities
        | B::OauthSsoFlaws
        | B::MfaBypass
        | B::PasswordResetFlaws
        | B::Ssrf
        | B::PathTraversal
        | B::FileUpload
        | B::Xxe
        | B::PrototypePollution
        | B::HttpRequestSmuggling
        | B::XssStored
        | B::XssBlind
        | B::PriceManipulation
        | B::QuantityTampering
        | B::CurrencyConfusion
        | B::CouponAbuse
        | B::RefundCashbackAbuse
        | B::RaceCondition
        | B::WorkflowSkip
        | B::OrderOfOperations
        | B::TransactionReplay
        | B::SubdomainTakeover => S::High,

        B::XssReflected
        | B::XssDom
        | B::XssMutation
        | B::LdapXpathCrlfInjection
        | B::GraphqlInjection
        | B::ForcedBrowsing
        | B::CorsMisconfig
        | B::BrokenSession
        | B::WebCachePoisoning
        | B::WebCacheDeception
        | B::HostHeaderAttacks
        | B::Hpp
        | B::Csrf
        | B::OpenRedirect
        | B::PostMessageFlaws
        | B::Cswsh
        | B::RoundingAbuse
        | B::QuotaTierBypass
        | B::ClientSideTrust
        | B::AccountLifecycleFlaws
        | B::FeatureInteraction
        | B::TimezoneManipulation
        | B::ExcessiveDataExposure
        | B::CryptoFailures
        | B::KnownCveSupplyChain => S::Medium,

        B::XssSelf
        | B::Clickjacking
        | B::DomClobbering
        | B::DanglingMarkupCss
        | B::OracleAbuse
        | B::RateLimitBypass
        | B::InfoDisclosure
        | B::ImproperAssetsManagement
        | B::ReDos => S::Low,
    }
}

/// Applies [`min_severity_for`] in raise-only mode. Never lowers a higher rating.
pub fn apply_severity_floor(
    rated: super::findings::KiboSeverity,
    bug_class: BugClass,
) -> (super::findings::KiboSeverity, Option<String>) {
    let floor = min_severity_for(bug_class);
    if rated < floor {
        (
            floor,
            Some(format!(
                "raised {} -> {} (minimum floor for {})",
                rated.label(),
                floor.label(),
                bug_class.id()
            )),
        )
    } else {
        (rated, None)
    }
}

/// One cell in the per-target endpoint × [`BugClass`] matrix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointTestEntry {
    pub method: String,
    pub path: String,
    pub bug_class: BugClass,
    pub status: TestStatus,
    pub notes: String,
    pub evidence_ref: Option<String>,
    pub attempts: u32,
    pub updated_at: u64,
    #[serde(default)]
    pub identity_verdicts: BTreeMap<TestIdentity, TestStatus>,
}

/// Coverage counts across a [`TargetTestMatrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixSummary {
    pub total: usize,
    pub not_tested: usize,
    pub testing: usize,
    pub refuted: usize,
    pub vuln: usize,
    pub skipped: usize,
}

/// Persistent matrix of endpoints and bug-class test verdicts for one target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetTestMatrix {
    entries: BTreeMap<String, EndpointTestEntry>,
}

fn cell_key(method: &str, path: &str, bug_class: BugClass) -> String {
    format!(
        "{} {}::{}",
        method.trim().to_ascii_uppercase(),
        path.trim(),
        bug_class.id()
    )
}

impl TargetTestMatrix {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &EndpointTestEntry> {
        self.entries.values()
    }

    /// Registers suggested bug classes for an endpoint as `NotTested` without
    /// overwriting any cell already tested or refuted. Returns number added.
    pub fn seed_endpoint(
        &mut self,
        method: &str,
        path: &str,
        query: &str,
        content_type: Option<&str>,
        now_ts: u64,
    ) -> usize {
        let m = method.trim().to_ascii_uppercase();
        let p = path.trim();
        if m.is_empty() || p.is_empty() {
            return 0;
        }
        let mut added = 0usize;
        for bug in suggest_bug_classes(&m, p, query, content_type) {
            let key = cell_key(&m, p, bug);
            if let std::collections::btree_map::Entry::Vacant(slot) = self.entries.entry(key) {
                slot.insert(EndpointTestEntry {
                    method: m.clone(),
                    path: p.to_owned(),
                    bug_class: bug,
                    status: TestStatus::NotTested,
                    notes: String::new(),
                    evidence_ref: None,
                    attempts: 0,
                    updated_at: now_ts,
                    identity_verdicts: BTreeMap::new(),
                });
                added += 1;
            }
        }
        added
    }

    /// Records or updates the test verdict for `(method, path, bug_class)`.
    pub fn set_status(
        &mut self,
        method: &str,
        path: &str,
        bug_class: BugClass,
        status: TestStatus,
        notes: Option<String>,
        evidence_ref: Option<String>,
        now_ts: u64,
    ) -> &EndpointTestEntry {
        let m = method.trim().to_ascii_uppercase();
        let p = path.trim();
        let key = cell_key(&m, p, bug_class);
        let entry = self
            .entries
            .entry(key)
            .or_insert_with(|| EndpointTestEntry {
                method: m,
                path: p.to_owned(),
                bug_class,
                status,
                notes: String::new(),
                evidence_ref: None,
                attempts: 0,
                updated_at: now_ts,
                identity_verdicts: BTreeMap::new(),
            });
        entry.status = status;
        if matches!(status, TestStatus::Testing | TestStatus::Refuted | TestStatus::Vuln) {
            entry.attempts = entry.attempts.saturating_add(1);
        }
        if let Some(note) = notes {
            entry.notes = note;
        }
        if evidence_ref.is_some() {
            entry.evidence_ref = evidence_ref;
        }
        entry.updated_at = now_ts;
        entry
    }

    /// Records the verdict for one identity perspective (`owner_a`, `other_b`,
    /// `anonymous`, `admin`) on a `(method, path, bug_class)` cell.
    /// Automatically promotes the aggregate status to `Vuln` if any non-owner
    /// identity triggers `Vuln`, or `Refuted` when all three core identities are refuted.
    #[allow(clippy::too_many_arguments)]
    pub fn set_identity_status(
        &mut self,
        method: &str,
        path: &str,
        bug_class: BugClass,
        identity: TestIdentity,
        status: TestStatus,
        notes: Option<String>,
        evidence_ref: Option<String>,
        now_ts: u64,
    ) -> &EndpointTestEntry {
        let m = method.trim().to_ascii_uppercase();
        let p = path.trim();
        let key = cell_key(&m, p, bug_class);
        let entry = self
            .entries
            .entry(key)
            .or_insert_with(|| EndpointTestEntry {
                method: m,
                path: p.to_owned(),
                bug_class,
                status: TestStatus::NotTested,
                notes: String::new(),
                evidence_ref: None,
                attempts: 0,
                updated_at: now_ts,
                identity_verdicts: BTreeMap::new(),
            });
        entry.identity_verdicts.insert(identity, status);
        if matches!(status, TestStatus::Testing | TestStatus::Refuted | TestStatus::Vuln) {
            entry.attempts = entry.attempts.saturating_add(1);
        }
        if status == TestStatus::Vuln && identity != TestIdentity::OwnerA {
            entry.status = TestStatus::Vuln;
        } else if TestIdentity::REQUIRED_THREE.iter().all(|id| {
            entry
                .identity_verdicts
                .get(id)
                .is_some_and(|s| *s == TestStatus::Refuted)
        }) {
            entry.status = TestStatus::Refuted;
        } else if entry.status == TestStatus::NotTested {
            entry.status = TestStatus::Testing;
        }
        if let Some(note) = notes {
            entry.notes = note;
        }
        if evidence_ref.is_some() {
            entry.evidence_ref = evidence_ref;
        }
        entry.updated_at = now_ts;
        entry
    }

    /// Returns which of the 3 required auth identities are still missing on this cell.
    pub fn missing_auth_identities(
        &self,
        method: &str,
        path: &str,
        bug_class: BugClass,
    ) -> Vec<TestIdentity> {
        let key = cell_key(method, path, bug_class);
        let Some(entry) = self.entries.get(&key) else {
            return TestIdentity::REQUIRED_THREE.to_vec();
        };
        TestIdentity::REQUIRED_THREE
            .into_iter()
            .filter(|id| {
                !entry
                    .identity_verdicts
                    .get(id)
                    .is_some_and(|s| matches!(s, TestStatus::Refuted | TestStatus::Vuln | TestStatus::Skipped))
            })
            .collect()
    }

    /// Lists authorization-class cells that have not yet been tested across all
    /// 3 identities (`owner_a`, `other_b`, `anonymous`).
    pub fn incomplete_auth_matrix(&self, limit: usize) -> Vec<(&EndpointTestEntry, Vec<TestIdentity>)> {
        let mut out = Vec::new();
        for entry in self.entries.values() {
            if !matches!(
                entry.bug_class,
                B::IdorBola | B::Bfla | B::PrivEscHorizontal | B::PrivEscVertical | B::MultiTenantBypass
            ) {
                continue;
            }
            let missing: Vec<TestIdentity> = TestIdentity::REQUIRED_THREE
                .into_iter()
                .filter(|id| {
                    !entry
                        .identity_verdicts
                        .get(id)
                        .is_some_and(|s| matches!(s, TestStatus::Refuted | TestStatus::Vuln | TestStatus::Skipped))
                })
                .collect();
            if !missing.is_empty() {
                out.push((entry, missing));
            }
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    pub fn summary(&self) -> MatrixSummary {
        let mut s = MatrixSummary {
            total: self.entries.len(),
            ..Default::default()
        };
        for item in self.entries.values() {
            match item.status {
                TestStatus::NotTested => s.not_tested += 1,
                TestStatus::Testing => s.testing += 1,
                TestStatus::Refuted => s.refuted += 1,
                TestStatus::Vuln => s.vuln += 1,
                TestStatus::Skipped => s.skipped += 1,
            }
        }
        s
    }

    /// Returns up to `limit` untested cells prioritizing business-logic/access/injection bugs.
    pub fn next_candidates(&self, limit: usize) -> Vec<&EndpointTestEntry> {
        let priority = |b: BugClass| match b.category() {
            C::AccessControl => 0,
            C::BusinessLogicAndRace => 1,
            C::AuthAndSession => 2,
            C::Injection => 3,
            C::ServerSideAndFiles => 4,
            C::HttpAndCaching => 5,
            C::ApiAndModernStack => 6,
            C::ClientSide => 7,
        };
        let mut pending: Vec<&EndpointTestEntry> = self
            .entries
            .values()
            .filter(|e| e.status == TestStatus::NotTested)
            .collect();
        pending.sort_by_key(|e| (priority(e.bug_class), &e.path, e.bug_class.id()));
        pending.truncate(limit);
        pending
    }

    /// Case-insensitive substring search across method, path, bug id/label, status, and notes.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&EndpointTestEntry> {
        let q = query.trim().to_ascii_lowercase();
        self.entries
            .values()
            .filter(|e| {
                q.is_empty()
                    || e.method.to_ascii_lowercase().contains(&q)
                    || e.path.to_ascii_lowercase().contains(&q)
                    || e.bug_class.id().contains(&q)
                    || e.bug_class.label().to_ascii_lowercase().contains(&q)
                    || e.status.label().contains(&q)
                    || e.notes.to_ascii_lowercase().contains(&q)
            })
            .take(limit)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_eight_categories_and_business_logic() {
        assert!(BUG_CATALOG.len() >= 65);
        for cat in BugCategory::ALL {
            assert!(
                BUG_CATALOG.iter().any(|d| d.category == cat),
                "missing category {cat:?}"
            );
        }
        assert_eq!(BugClass::from_id("price_manipulation"), Some(B::PriceManipulation));
        assert_eq!(BugClass::from_id("xss_blind"), Some(B::XssBlind));
        assert_eq!(BugClass::from_id("race_condition"), Some(B::RaceCondition));
    }

    #[test]
    fn heuristic_mapper_suggests_expected_bug_classes() {
        let checkout = suggest_bug_classes("POST", "/api/v1/checkout/order", "", Some("application/json"));
        assert!(checkout.contains(&B::PriceManipulation));
        assert!(checkout.contains(&B::QuantityTampering));
        assert!(checkout.contains(&B::RaceCondition));
        assert!(checkout.contains(&B::WorkflowSkip));

        let upload = suggest_bug_classes("POST", "/upload/avatar", "", Some("multipart/form-data"));
        assert!(upload.contains(&B::FileUpload));
        assert!(upload.contains(&B::PathTraversal));

        let coupon = suggest_bug_classes("POST", "/promo/apply-coupon", "", None);
        assert!(coupon.contains(&B::CouponAbuse));
        assert!(coupon.contains(&B::RaceCondition));
    }

    #[test]
    fn matrix_tracks_verdicts_without_overwriting_tested_cells() {
        let mut matrix = TargetTestMatrix::default();
        let added = matrix.seed_endpoint("POST", "/api/checkout", "", Some("application/json"), 10);
        assert!(added > 0);
        matrix.set_status(
            "POST",
            "/api/checkout",
            B::PriceManipulation,
            TestStatus::Refuted,
            Some("Server recomputes price from DB".into()),
            Some("req#12".into()),
            20,
        );
        // Re-seeding must not overwrite refuted status.
        assert_eq!(
            matrix.seed_endpoint("POST", "/api/checkout", "", Some("application/json"), 30),
            0
        );
        let summary = matrix.summary();
        assert_eq!(summary.refuted, 1);
        assert_eq!(summary.not_tested, added - 1);
        assert!(!matrix.search("price_manipulation", 5).is_empty());
        assert!(matrix
            .next_candidates(added)
            .iter()
            .all(|e| e.bug_class != B::PriceManipulation));
    }

    #[test]
    fn severity_floor_only_raises_and_identity_matrix_requires_three_perspectives() {
        use super::super::findings::KiboSeverity as S;
        let (sev, note) = apply_severity_floor(S::Low, B::Sqli);
        assert_eq!(sev, S::Critical);
        assert!(note.is_some());
        let (kept, no_note) = apply_severity_floor(S::Critical, B::IdorBola);
        assert_eq!(kept, S::Critical);
        assert!(no_note.is_none());

        let mut matrix = TargetTestMatrix::default();
        matrix.set_identity_status("GET", "/api/orders/1", B::IdorBola, TestIdentity::OwnerA, TestStatus::Refuted, None, None, 1);
        assert_eq!(matrix.missing_auth_identities("GET", "/api/orders/1", B::IdorBola), vec![TestIdentity::OtherB, TestIdentity::Anonymous]);
        matrix.set_identity_status("GET", "/api/orders/1", B::IdorBola, TestIdentity::OtherB, TestStatus::Vuln, Some("read other order".into()), None, 2);
        let cell = matrix.entries().find(|e| e.bug_class == B::IdorBola).expect("cell");
        assert_eq!(cell.status, TestStatus::Vuln);
    }
}
