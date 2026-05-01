const refreshBtn = document.getElementById("refreshBtn");
const resetBtn = document.getElementById("resetBtn");
const simulateBtn = document.getElementById("simulateBtn");
const simulateAccountBtn = document.getElementById("simulateAccountBtn");
const pollMailBtn = document.getElementById("pollMailBtn");
const logoutBtn = document.getElementById("logoutBtn");
const localLoginForm = document.getElementById("localLoginForm");
const mailConfigForm = document.getElementById("mailConfigForm");
const mailProvider = document.getElementById("mailProvider");
const langEnBtn = document.getElementById("langEnBtn");
const langHeBtn = document.getElementById("langHeBtn");
const POLL_INTERVAL_SECONDS = 5;
let currentLanguage = "he";

const MAIL_PROVIDERS = {
  gmail: { host: "imap.gmail.com", port: 993 },
  outlook: { host: "outlook.office365.com", port: 993 },
  yahoo: { host: "imap.mail.yahoo.com", port: 993 },
  custom: { host: "", port: 993 },
};

const translations = {
  en: {
    languageLabel: "Language",
    heroEyebrow: "Simple Security Demo",
    heroTitle: "Intrusion Attempt Detection System",
    heroText:
      "A simple screen that shows how the system detects suspicious logins, including a safe brute force simulation and reports from security emails.",
    heroNote:
      "Important: everything on this screen is a simulation until you connect a real source such as security alert email.",
    systemHealth: "System Health",
    livePolling: "Live Polling",
    pollingValue: `${POLL_INTERVAL_SECONDS}s Interval`,
    snapshotKicker: "Quick Status",
    metricsTitle: "What Is Happening Now",
    metricsNote: "A simple summary of attempts, alerts, and watched accounts.",
    refresh: "Refresh",
    eventsInMemory: "Attempts Saved",
    alertsRaised: "Alerts",
    failedAttempts: "Failed Attempts",
    successRate: "Success Rate",
    watchedAccounts: "Important Accounts",
    controlsKicker: "Tests",
    actionsTitle: "Simple Actions",
    simulateBruteForce: "Run Safe Brute Force Demo",
    simulateAccountRisk: "Run Linked Account Demo",
    pollMail: "Read Security Mail Now",
    resetMemory: "Reset Memory",
    actionsNote:
      "These buttons do not attack anything real. They only create safe demo events for testing the detector.",
    alertsKicker: "Alerts",
    alertsTitle: "What Was Detected",
    severityLegend: "Severity",
    high: "High",
    medium: "Medium",
    low: "Low",
    intelKicker: "Sources",
    topIpsTitle: "Active IP Addresses",
    intelNote: "Addresses that appeared the most in the current data.",
    accountsKicker: "Important Accounts",
    accountsTitle: "Login Attempts For Important Accounts",
    accountsNote:
      "This area shows demo data or real alerts about accounts linked to your email.",
    accountEventsKicker: "Important Accounts",
    accountEventsTitle: "Latest Attempts For Important Accounts",
    mailKicker: "Security Mail",
    mailTitle: "Detection From Emails",
    mailNote:
      "Only after connecting a mailbox source can the system read security alerts and compare IPs to trusted ones.",
    connectMail: "Connect Mail",
    mailConfigHelp:
      "Use a mailbox app password here, not your main password. Settings are kept only while the server is running.",
    mailAddressPlaceholder: "Email address",
    mailHostPlaceholder: "IMAP host, for example imap.gmail.com",
    mailPasswordPlaceholder: "App password",
    mailPortHelp: "The number is the mail server port. In most cases you can leave 993.",
    mailConnectWorking: "Connecting to the mailbox...",
    mailConnectSuccess: "Mailbox connected successfully.",
    mailConnectFailed: "Mailbox connection failed. Check the email, IMAP host, and app password.",
    mailEventsKicker: "Security Emails",
    mailEventsTitle: "Attempts Found In Emails",
    eventsKicker: "Events",
    eventsTitle: "General Login Attempts",
    eventsNote: "General login events used by the detector.",
    timestamp: "Timestamp",
    user: "User",
    sourceIp: "Source IP",
    service: "Service",
    account: "Account",
    location: "Location",
    trusted: "Trusted",
    result: "Result",
    noEvents: "No events available.",
    noTraffic: "No traffic collected yet.",
    noAlerts: "No alerts yet.",
    noAccountActivity: "No protected account activity yet.",
    noAccountEvents: "No account attempts available.",
    noMailEvents: "No login attempts were extracted from mail yet.",
    noMailStatus: "Mail monitor status is not available yet.",
    operational: "Operational",
    degraded: "Degraded",
    total: "total",
    observedSource: "Observed source with notable traffic",
    attempts: "attempts",
    success: "Success",
    fail: "Fail",
    challenge: "Challenge",
    linkedByEmail: "Linked by email",
    suspiciousAccess: "Suspicious access",
    lastSeen: "Last seen",
    yes: "Yes",
    no: "No",
    enabled: "Enabled",
    configured: "Configured",
    running: "Running",
    lastPoll: "Last poll",
    trustedIps: "Trusted IPs",
    mailboxUser: "Mailbox user",
    localIps: "Local IPs",
    loginTitle: "Quick Access",
    loginText: "Enter a display name to personalize the screen.",
    loginButton: "Enter",
    logout: "Logout",
    welcomePrefix: "Welcome",
    loginHelp: "No password or external account is needed here.",
    namePlaceholder: "Your name",
    emailPlaceholder: "Email (optional)",
    loginWorking: "Signing in...",
    loginFailed: "Login failed. Please refresh the page and make sure the server was restarted.",
  },
  he: {
    languageLabel: "שפה",
    heroEyebrow: "הדגמת אבטחה פשוטה",
    heroTitle: "מערכת זיהוי ניסיונות פריצה",
    heroText:
      "מסך פשוט שמראה איך המערכת מזהה ניסיון התחברות חשוד, כולל סימולציית brute force בטוחה ודיווחים ממיילי אבטחה.",
    heroNote:
      "חשוב: כל מה שמופיע במסך הוא סימולציה עד שמחברים מקור מידע אמיתי כמו מייל אבטחה.",
    systemHealth: "מצב מערכת",
    livePolling: "רענון חי",
    pollingValue: `כל ${POLL_INTERVAL_SECONDS} שניות`,
    snapshotKicker: "מצב מהיר",
    metricsTitle: "מה קורה עכשיו",
    metricsNote: "סיכום פשוט של ניסיונות, התראות וחשבונות חשובים.",
    refresh: "רענון",
    eventsInMemory: "ניסיונות שנשמרו",
    alertsRaised: "התראות",
    failedAttempts: "ניסיונות כושלים",
    successRate: "אחוז הצלחה",
    watchedAccounts: "חשבונות חשובים",
    controlsKicker: "בדיקות",
    actionsTitle: "פעולות פשוטות",
    simulateBruteForce: "הפעל הדגמת Brute Force בטוחה",
    simulateAccountRisk: "הפעל הדגמת חשבונות מקושרים",
    pollMail: "קרא מיילי אבטחה עכשיו",
    resetMemory: "איפוס זיכרון",
    actionsNote:
      "הכפתורים כאן לא תוקפים שום דבר אמיתי. הם רק מייצרים אירועי הדגמה בטוחים כדי לבדוק את הזיהוי.",
    alertsKicker: "התראות",
    alertsTitle: "מה המערכת זיהתה",
    severityLegend: "חומרה",
    high: "גבוה",
    medium: "בינוני",
    low: "נמוך",
    intelKicker: "מקורות",
    topIpsTitle: "כתובות פעילות",
    intelNote: "כתובות שהופיעו הכי הרבה בנתונים הנוכחיים.",
    accountsKicker: "חשבונות חשובים",
    accountsTitle: "ניסיונות התחברות לחשבונות חשובים",
    accountsNote:
      "האזור הזה מציג נתוני הדגמה או התראות אמיתיות על חשבונות שמקושרים למייל שלך.",
    accountEventsKicker: "חשבונות חשובים",
    accountEventsTitle: "ניסיונות אחרונים לחשבונות חשובים",
    mailKicker: "מייל אבטחה",
    mailTitle: "זיהוי מתוך מיילים",
    mailNote:
      "רק אחרי חיבור מקור מייל אמיתי המערכת תוכל לקרוא התראות אבטחה ולהשוות כתובות IP לכתובות מוכרות.",
    connectMail: "חבר מייל",
    mailConfigHelp:
      "השתמש כאן בסיסמת אפליקציה של המייל, לא בסיסמה הראשית. ההגדרות נשמרות רק כל עוד השרת פועל.",
    mailAddressPlaceholder: "כתובת מייל",
    mailHostPlaceholder: "שרת IMAP, למשל imap.gmail.com",
    mailPasswordPlaceholder: "סיסמת אפליקציה",
    mailPortHelp: "המספר הוא ה-port של שרת המייל. ברוב המקרים פשוט משאירים 993.",
    mailConnectWorking: "מתבצע חיבור למייל...",
    mailConnectSuccess: "המייל חובר בהצלחה.",
    mailConnectFailed: "החיבור למייל נכשל. בדוק מייל, שרת IMAP וסיסמת אפליקציה.",
    mailEventsKicker: "מיילי אבטחה",
    mailEventsTitle: "ניסיונות שזוהו מתוך מיילים",
    eventsKicker: "אירועים",
    eventsTitle: "ניסיונות התחברות כלליים",
    eventsNote: "אירועי התחברות כלליים שעליהם המערכת מפעילה זיהוי.",
    timestamp: "זמן",
    user: "משתמש",
    sourceIp: "כתובת IP",
    service: "שירות",
    account: "חשבון",
    location: "מיקום",
    trusted: "מוכר",
    result: "תוצאה",
    noEvents: "אין עדיין אירועים להצגה.",
    noTraffic: "עדיין לא נאספה תעבורה.",
    noAlerts: "עדיין אין התראות.",
    noAccountActivity: "עדיין אין פעילות בחשבונות המוגנים.",
    noAccountEvents: "אין עדיין ניסיונות לחשבונות חשובים.",
    noMailEvents: "עדיין לא זוהו ניסיונות התחברות מתוך המייל.",
    noMailStatus: "עדיין אין מצב זמין למוניטור המייל.",
    operational: "תקין",
    degraded: "תקלה",
    total: 'סה"כ',
    observedSource: "מקור תעבורה שנצפה עם פעילות בולטת",
    attempts: "ניסיונות",
    success: "הצלחה",
    fail: "כישלון",
    challenge: "אימות נוסף",
    linkedByEmail: "מקושר דרך מייל",
    suspiciousAccess: "גישה חשודה",
    lastSeen: "נראה לאחרונה",
    yes: "כן",
    no: "לא",
    enabled: "מופעל",
    configured: "מוגדר",
    running: "רץ",
    lastPoll: "בדיקה אחרונה",
    trustedIps: "כתובות IP מוכרות",
    mailboxUser: "משתמש מייל",
    localIps: "כתובות IP מקומיות",
    loginTitle: "כניסה מהירה",
    loginText: "הכנס שם תצוגה כדי להתאים אישית את המסך.",
    loginButton: "כניסה",
    logout: "התנתקות",
    welcomePrefix: "ברוך הבא",
    loginHelp: "לא צריך כאן סיסמה או חשבון חיצוני.",
    namePlaceholder: "השם שלך",
    emailPlaceholder: "אימייל (לא חובה)",
    loginWorking: "מתבצעת כניסה...",
    loginFailed: "הכניסה נכשלה. נסה לרענן את הדף ולוודא שהשרת הופעל מחדש.",
  },
};

async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
  }
  return response.json();
}

function t(key) {
  return translations[currentLanguage][key] ?? translations.en[key] ?? key;
}

function applyTranslations() {
  document.documentElement.lang = currentLanguage;
  document.documentElement.dir = currentLanguage === "he" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
    element.placeholder = t(element.dataset.i18nPlaceholder);
  });
  document.getElementById("pollingBadge").textContent = t("pollingValue");
  langEnBtn.classList.toggle("is-active", currentLanguage === "en");
  langHeBtn.classList.toggle("is-active", currentLanguage === "he");
}

function renderAuthState(authState) {
  const loggedOut = document.getElementById("authLoggedOut");
  const loggedIn = document.getElementById("authLoggedIn");
  const welcomeMessage = document.getElementById("welcomeMessage");
  const welcomeEmail = document.getElementById("welcomeEmail");

  if (authState.authenticated) {
    loggedOut.classList.add("hidden");
    loggedIn.classList.remove("hidden");
    welcomeMessage.textContent = `${t("welcomePrefix")}, ${authState.user.name || authState.user.email || "User"}`;
    welcomeEmail.textContent = authState.user.email || "";
    return;
  }

  loggedIn.classList.add("hidden");
  loggedOut.classList.remove("hidden");
}

function setHealth(status) {
  const badge = document.getElementById("healthBadge");
  badge.className = "health";
  if (status === "ok") {
    badge.classList.add("health--ok");
    badge.textContent = t("operational");
    return;
  }
  badge.classList.add("health--fail");
  badge.textContent = t("degraded");
}

function applyMailProviderPreset() {
  const selected = MAIL_PROVIDERS[mailProvider.value] || MAIL_PROVIDERS.gmail;
  const hostInput = document.getElementById("mailImapHost");
  const portInput = document.getElementById("mailImapPort");
  hostInput.value = selected.host;
  portInput.value = selected.port;
  hostInput.readOnly = mailProvider.value !== "custom";
}

function translateResult(result) {
  if (result === "success") {
    return t("success");
  }
  if (result === "challenge") {
    return t("challenge");
  }
  return t("fail");
}

function renderStats(stats) {
  document.getElementById("eventsCount").textContent = stats.events_in_memory;
  document.getElementById("alertsCount").textContent = stats.alerts_in_memory;
  document.getElementById("failedCount").textContent = stats.failed_attempts;
  document.getElementById("successRate").textContent = `${stats.success_rate}%`;
  document.getElementById("watchedAccounts").textContent = stats.watched_accounts;

  const topIps = document.getElementById("topIps");
  if (!stats.top_source_ips.length) {
    topIps.className = "intel-list empty-state";
    topIps.textContent = t("noTraffic");
    return;
  }

  topIps.className = "intel-list";
  topIps.innerHTML = stats.top_source_ips
    .map(
      (item) => `
        <div class="intel-item">
          <div>
            <strong>${item.source_ip}</strong>
            <div class="panel__meta">${t("observedSource")}</div>
          </div>
          <span class="severity-pill severity-pill--medium">${item.attempts} ${t("attempts")}</span>
        </div>
      `,
    )
    .join("");
}

function renderAlerts(alerts) {
  const list = document.getElementById("alertsList");
  document.getElementById("alertsMeta").textContent = `${alerts.length} ${t("total")}`;
  if (!alerts.length) {
    list.className = "alert-list empty-state";
    list.textContent = t("noAlerts");
    return;
  }

  list.className = "alert-list";
  list.innerHTML = alerts
    .map((alert) => {
      const evidence = Object.entries(alert.evidence)
        .slice(0, 3)
        .map(
          ([key, value]) => `
            <div class="evidence-row">
              <span class="panel__meta">${key.replaceAll("_", " ")}</span>
              <strong>${Array.isArray(value) ? value.join(", ") : value}</strong>
            </div>
          `,
        )
        .join("");

      return `
        <article class="alert-card">
          <div class="alert-card__top">
            <div>
              <h3>${alert.alert_type.replaceAll("_", " ")}</h3>
              <p>${alert.reason}</p>
            </div>
            <span class="severity-pill severity-pill--${alert.severity}">${alert.severity}</span>
          </div>
          ${evidence}
        </article>
      `;
    })
    .join("");
}

function renderAccounts(accounts) {
  const container = document.getElementById("accountsOverview");
  if (!accounts.length) {
    container.className = "account-grid empty-state";
    container.textContent = t("noAccountActivity");
    return;
  }

  container.className = "account-grid";
  container.innerHTML = accounts
    .map(
      (account) => `
        <article class="account-card">
          <div class="account-card__top">
            <div>
              <h3>${account.service_name}</h3>
              <p>${account.account_label}</p>
            </div>
            <span class="severity-pill severity-pill--${account.severity}">${account.severity}</span>
          </div>
          <div class="account-card__row">
            <span class="panel__meta">${t("result")}</span>
            <strong>${translateResult(account.last_result)}</strong>
          </div>
          <div class="account-card__row">
            <span class="panel__meta">${t("location")}</span>
            <strong>${account.location || "-"}</strong>
          </div>
          <div class="account-card__row">
            <span class="panel__meta">${t("lastSeen")}</span>
            <strong>${new Date(account.last_seen).toLocaleString(currentLanguage === "he" ? "he-IL" : "en-US")}</strong>
          </div>
          <div class="account-card__row">
            <span class="panel__meta">${t("linkedByEmail")}</span>
            <strong>${account.via_email ? t("yes") : t("no")}</strong>
          </div>
          <div class="account-card__row">
            <span class="panel__meta">${t("suspiciousAccess")}</span>
            <strong>${account.suspicious ? t("yes") : t("no")}</strong>
          </div>
        </article>
      `,
    )
    .join("");
}

function renderMailStatus(status) {
  const container = document.getElementById("mailStatus");
  if (!status) {
    container.className = "account-grid empty-state";
    container.textContent = t("noMailStatus");
    return;
  }

  const trustList = [...(status.trusted_ips || []), ...(status.local_ips || [])]
    .filter(Boolean)
    .join(", ");
  container.className = "account-grid";
  container.innerHTML = `
    <article class="account-card">
      <div class="account-card__top">
        <div>
          <h3>${t("mailTitle")}</h3>
          <p>${status.username || "-"}</p>
        </div>
        <span class="severity-pill severity-pill--${status.running ? "low" : "medium"}">${status.running ? t("running") : t("configured")}</span>
      </div>
      <div class="account-card__row">
        <span class="panel__meta">${t("enabled")}</span>
        <strong>${status.enabled ? t("yes") : t("no")}</strong>
      </div>
      <div class="account-card__row">
        <span class="panel__meta">${t("configured")}</span>
        <strong>${status.configured ? t("yes") : t("no")}</strong>
      </div>
      <div class="account-card__row">
        <span class="panel__meta">${t("lastPoll")}</span>
        <strong>${status.last_poll || "-"}</strong>
      </div>
      <div class="account-card__row">
        <span class="panel__meta">${t("trustedIps")}</span>
        <strong>${trustList || "-"}</strong>
      </div>
      <div class="account-card__row">
        <span class="panel__meta">${t("mailboxUser")}</span>
        <strong>${status.username || "-"}</strong>
      </div>
    </article>
  `;
}

function renderEvents(events) {
  const table = document.getElementById("eventsTable");
  if (!events.length) {
    table.innerHTML = `<tr><td colspan="4" class="empty-cell">${t("noEvents")}</td></tr>`;
    return;
  }

  table.innerHTML = events
    .map(
      (event) => `
        <tr>
          <td>${new Date(event.timestamp).toLocaleString(currentLanguage === "he" ? "he-IL" : "en-US")}</td>
          <td>${event.username}</td>
          <td>${event.source_ip}</td>
          <td>
            <span class="result-pill result-pill--${event.success ? "success" : "fail"}">
              ${event.success ? t("success") : t("fail")}
            </span>
          </td>
        </tr>
      `,
    )
    .join("");
}

function renderAccountEvents(events) {
  const table = document.getElementById("accountEventsTable");
  if (!events.length) {
    table.innerHTML = `<tr><td colspan="5" class="empty-cell">${t("noAccountEvents")}</td></tr>`;
    return;
  }

  table.innerHTML = events
    .map(
      (event) => {
        const pillClass =
          event.result === "success"
            ? "success"
            : event.result === "challenge"
              ? "challenge"
              : "fail";
        return `
          <tr>
            <td>${new Date(event.timestamp).toLocaleString(currentLanguage === "he" ? "he-IL" : "en-US")}</td>
            <td>${event.service_name}</td>
            <td>${event.account_label}</td>
            <td>${event.location || "-"}</td>
            <td>
              <span class="result-pill result-pill--${pillClass}">
                ${translateResult(event.result)}
              </span>
            </td>
          </tr>
        `;
      },
    )
    .join("");
}

function renderMailEvents(events) {
  const table = document.getElementById("mailEventsTable");
  if (!events.length) {
    table.innerHTML = `<tr><td colspan="5" class="empty-cell">${t("noMailEvents")}</td></tr>`;
    return;
  }

  table.innerHTML = events
    .map(
      (event) => `
        <tr>
          <td>${new Date(event.timestamp).toLocaleString(currentLanguage === "he" ? "he-IL" : "en-US")}</td>
          <td>${event.service_name}</td>
          <td>${event.source_ip}</td>
          <td>${event.trusted_ip_match ? t("yes") : t("no")}</td>
          <td>
            <span class="result-pill result-pill--${event.result === "success" ? "success" : event.result === "challenge" ? "challenge" : "fail"}">
              ${translateResult(event.result)}
            </span>
          </td>
        </tr>
      `,
    )
    .join("");
}

async function loadDashboard() {
  try {
    const [health, stats, alerts, events, accounts, accountEvents, mailStatus, mailEvents, authState] = await Promise.all([
      fetchJson("/health"),
      fetchJson("/stats"),
      fetchJson("/alerts"),
      fetchJson("/events/recent"),
      fetchJson("/accounts/overview"),
      fetchJson("/accounts/recent"),
      fetchJson("/mail-monitor/status"),
      fetchJson("/mail-monitor/recent"),
      fetchJson("/auth/me"),
    ]);
    setHealth(health.status);
    renderStats(stats);
    renderAlerts(alerts.alerts);
    renderEvents(events.events);
    renderAccounts(accounts.accounts);
    renderAccountEvents(accountEvents.events);
    renderMailStatus(mailStatus);
    renderMailEvents(mailEvents.events);
    renderAuthState(authState);
  } catch (error) {
    setHealth("fail");
    console.error(error);
  }
}

async function localLogin(event) {
  event.preventDefault();
  const name = document.getElementById("loginName").value.trim();
  const email = document.getElementById("loginEmail").value.trim();
  const authHint = document.getElementById("authHint");
  if (!name) {
    authHint.textContent = currentLanguage === "he" ? "צריך להזין שם כדי להיכנס." : "Please enter a name to continue.";
    return;
  }
  authHint.textContent = t("loginHelp");
  authHint.textContent = t("loginWorking");
  try {
    const authState = await fetchJson("/auth/local", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        email,
      }),
    });
    renderAuthState(authState);
    authHint.textContent = t("loginHelp");
    await loadDashboard();
  } catch (error) {
    authHint.textContent = t("loginFailed");
    console.error(error);
  }
}

async function logout() {
  await fetchJson("/auth/logout", { method: "POST" });
  await loadDashboard();
}

async function pollMailNow() {
  await fetchJson("/mail-monitor/poll", { method: "POST" });
  await loadDashboard();
}

async function configureMail(event) {
  event.preventDefault();
  const hint = document.getElementById("mailConfigHint");
  hint.textContent = t("mailConnectWorking");
  try {
    await fetchJson("/mail-monitor/configure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: true,
        username: document.getElementById("mailAddress").value.trim(),
        imap_host: document.getElementById("mailImapHost").value.trim(),
        imap_port: Number(document.getElementById("mailImapPort").value || 993),
        app_password: document.getElementById("mailAppPassword").value.trim(),
        mailbox: "INBOX",
        poll_interval_seconds: 60,
      }),
    });
    hint.textContent = t("mailConnectSuccess");
    await loadDashboard();
  } catch (error) {
    hint.textContent = t("mailConnectFailed");
    console.error(error);
  }
}

function setLanguage(language) {
  currentLanguage = language;
  applyTranslations();
  loadDashboard();
}

async function resetMemory() {
  await fetchJson("/reset", { method: "POST" });
  await loadDashboard();
}

async function simulateBruteForce() {
  const username = "admin";
  const sourceIp = "198.51.100.77";
  for (let index = 0; index < 6; index += 1) {
    await fetchJson("/events/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        timestamp: new Date(Date.now() + index * 1000).toISOString(),
        username,
        source_ip: sourceIp,
        success: false,
        user_agent: "SOC-demo-client",
        country: "IL",
      }),
    });
  }
  await loadDashboard();
}

async function simulateAccountRisk() {
  const samples = [
    {
      service_name: "Gmail",
      account_label: "primary.email@example.com",
      source_ip: "203.0.113.120",
      result: "failed",
      location: "Moscow",
      via_email: false,
      suspicious: true,
      note: "Unknown location login attempt",
    },
    {
      service_name: "Steam",
      account_label: "main-gaming-account",
      source_ip: "203.0.113.120",
      result: "challenge",
      location: "Moscow",
      via_email: true,
      suspicious: true,
      note: "Recovery flow touched through linked email",
    },
    {
      service_name: "Epic Games",
      account_label: "tournament-profile",
      source_ip: "198.51.100.21",
      result: "failed",
      location: "Bucharest",
      via_email: true,
      suspicious: false,
      note: "Repeated failed attempts",
    },
  ];

  for (const sample of samples) {
    await fetchJson("/events/account-access", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        timestamp: new Date().toISOString(),
        ...sample,
      }),
    });
  }

  await loadDashboard();
}

refreshBtn.addEventListener("click", loadDashboard);
resetBtn.addEventListener("click", resetMemory);
simulateBtn.addEventListener("click", simulateBruteForce);
simulateAccountBtn.addEventListener("click", simulateAccountRisk);
pollMailBtn.addEventListener("click", pollMailNow);
logoutBtn.addEventListener("click", logout);
localLoginForm.addEventListener("submit", localLogin);
mailConfigForm.addEventListener("submit", configureMail);
mailProvider.addEventListener("change", applyMailProviderPreset);
langEnBtn.addEventListener("click", () => setLanguage("en"));
langHeBtn.addEventListener("click", () => setLanguage("he"));

applyTranslations();
applyMailProviderPreset();
loadDashboard();
setInterval(loadDashboard, POLL_INTERVAL_SECONDS * 1000);
