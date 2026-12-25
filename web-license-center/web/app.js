const $ = (id) => document.getElementById(id);
const loginView = $("login-view");
const dashboardView = $("dashboard-view");
const loginError = $("login-error");
const issueError = $("issue-error");
let toastTimer;

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add("hidden"), 3500);
}

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    "X-Requested-With": "XMLHttpRequest",
    ...(options.headers || {})
  };
  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "same-origin",
    cache: "no-store"
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== "/api/login") showLogin();
    throw new Error(body.error || "حدث خطأ في الاتصال بالخادم.");
  }
  return body;
}

function showLogin() {
  loginView.classList.remove("hidden");
  dashboardView.classList.add("hidden");
  $("logout-button").classList.add("hidden");
}

function showDashboard() {
  loginView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  $("logout-button").classList.remove("hidden");
}

function formatDate(timestamp) {
  if (!timestamp) return "دائم";
  return new Intl.DateTimeFormat("ar-EG", {year:"numeric",month:"short",day:"numeric"}).format(new Date(timestamp * 1000));
}

function addCell(row, text, className = "") {
  const cell = document.createElement("td");
  cell.textContent = text ?? "—";
  if (className) cell.className = className;
  row.appendChild(cell);
}

async function loadHistory() {
  const body = $("history-body");
  body.replaceChildren();
  const loading = document.createElement("tr");
  const loadingCell = document.createElement("td");
  loadingCell.colSpan = 5;
  loadingCell.className = "empty-cell";
  loadingCell.textContent = "جارٍ تحميل السجل...";
  loading.appendChild(loadingCell);
  body.appendChild(loading);
  const result = await api("/api/licenses", {method:"GET", headers:{"X-Requested-With":"XMLHttpRequest"}});
  const licenses = result.licenses || [];
  $("total-count").textContent = String(licenses.length);
  body.replaceChildren();
  if (!licenses.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty-cell";
    cell.textContent = "لا توجد تراخيص صادرة حتى الآن.";
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const license of licenses) {
    const row = document.createElement("tr");
    addCell(row, license.customerName);
    addCell(row, license.hwid, "hwid-cell");
    addCell(row, String(license.tier || "").toUpperCase());
    addCell(row, formatDate(license.issuedAt));
    addCell(row, formatDate(license.expiresAt));
    body.appendChild(row);
  }
}

async function enterDashboard() {
  try {
    await api("/api/status", {method:"GET", headers:{"X-Requested-With":"XMLHttpRequest"}});
    showDashboard();
    await loadHistory();
  } catch (error) {
    showLogin();
    if (error.message && !error.message.includes("يلزم تسجيل الدخول") && !error.message.includes("انتهت الجلسة")) {
      showToast(error.message);
    }
  }
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  loginError.textContent = "";
  const button = event.currentTarget.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await api("/api/login", {
      method:"POST",
      body:JSON.stringify({password:$("login-password").value})
    });
    $("login-password").value = "";
    showDashboard();
    await loadHistory();
  } catch (error) {
    loginError.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("issue-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  issueError.textContent = "";
  $("issued-result").classList.add("hidden");
  const button = $("issue-button");
  button.disabled = true;
  const days = Number($("days").value);
  try {
    if (!Number.isInteger(days) || days < 0 || days > 3650) {
      throw new Error("المدة يجب أن تكون بين صفر و3650 يومًا.");
    }
    const result = await api("/api/licenses", {
      method:"POST",
      body:JSON.stringify({
        customerName:$("customer-name").value,
        hwid:$("hwid").value,
        days,
        tier:$("tier").value
      })
    });
    $("issued-license-id").textContent = result.licenseId;
    $("issued-token").value = result.token;
    $("issued-result").classList.remove("hidden");
    $("hwid").value = "";
    showToast("تم إصدار الترخيص بنجاح.");
    await loadHistory();
  } catch (error) {
    issueError.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("copy-token").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("issued-token").value);
    showToast("تم نسخ رمز الترخيص.");
  } catch {
    $("issued-token").select();
    showToast("تعذر النسخ التلقائي. حدد الرمز وانسخه يدويًا.");
  }
});

$("refresh-button").addEventListener("click", async () => {
  try {
    await loadHistory();
    showToast("تم تحديث سجل التراخيص.");
  } catch (error) {
    showToast(error.message);
  }
});

$("logout-button").addEventListener("click", async () => {
  try {
    await api("/api/logout", {method:"POST", body:"{}"});
  } catch {}
  showLogin();
  showToast("تم تسجيل الخروج.");
});

enterDashboard();
