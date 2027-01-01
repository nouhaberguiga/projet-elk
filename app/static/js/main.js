document.addEventListener("DOMContentLoaded", () => {
    loadDashboardStats();
});

async function loadDashboardStats() {
    const totalLogs = document.getElementById("total-logs");
    const totalAlerts = document.getElementById("total-alerts");
    const criticalEvents = document.getElementById("critical-events");
    const systemStatus = document.querySelector(".system-status");

    // Ne pas exécuter le Dashboard sur les autres pages
    if (!totalLogs || !totalAlerts || !criticalEvents || !systemStatus) {
        return;
    }

    try {
        const [statsResponse, alertsResponse] = await Promise.all([
            fetch("/api/stats"),
            fetch("/api/alerts?status=open")
        ]);

        if (!statsResponse.ok || !alertsResponse.ok) {
            throw new Error("Erreur lors de la récupération des données");
        }

        const stats = await statsResponse.json();
        const alerts = await alertsResponse.json();

        if (stats.status !== "success" || alerts.status !== "success") {
            throw new Error("Erreur API");
        }

        totalLogs.textContent = stats.total_logs ?? 0;
        totalAlerts.textContent = alerts.count ?? alerts.alerts.length;
        criticalEvents.textContent = stats.by_severity?.high ?? 0;

        systemStatus.textContent = "En ligne";
        systemStatus.style.color = "#22c55e";

        renderChart("status-chart", stats.by_status, {
            success: { label: "Succès", color: "#22c55e" },
            failure: { label: "Échecs", color: "#ef4444" },
            denied: { label: "Refusés", color: "#f59e0b" }
        });

        renderChart("severity-chart", stats.by_severity, {
            high: { label: "Élevée", color: "#ef4444" },
            medium: { label: "Moyenne", color: "#f59e0b" },
            low: { label: "Faible", color: "#22c55e" }
        });

    } catch (error) {
        console.error("Dashboard error:", error);

        totalLogs.textContent = "Erreur";
        totalAlerts.textContent = "Erreur";
        criticalEvents.textContent = "Erreur";

        systemStatus.textContent = "Indisponible";
        systemStatus.style.color = "#ef4444";
    }
}

function renderChart(elementId, data, configuration) {
    const container = document.getElementById(elementId);

    if (!container) return;

    const entries = Object.entries(configuration).map(([key, config]) => ({
        label: config.label,
        value: Number(data?.[key] ?? 0),
        color: config.color
    }));

    const maxValue = Math.max(...entries.map(item => item.value), 1);

    container.innerHTML = entries.map(item => {
        const percentage = (item.value / maxValue) * 100;

        return `
            <div class="chart-row">
                <span class="chart-label">${item.label}</span>
                <div class="chart-track">
                    <div class="chart-fill"
                         style="width: ${percentage}%; background: ${item.color}">
                    </div>
                </div>
                <span class="chart-value">${item.value}</span>
            </div>
        `;
    }).join("");
}

// LOGS PAGE

let currentLogsPage = 1;

document.addEventListener("DOMContentLoaded", () => {
    const searchButton = document.getElementById("search-logs-btn");
    const resetButton = document.getElementById("reset-logs-btn");
    const previousButton = document.getElementById("previous-page");
    const nextButton = document.getElementById("next-page");

    if (!searchButton) return;

    const exportButton = document.getElementById("export-logs-btn");

    if (exportButton) {
        exportButton.addEventListener("click", exportLogs);
    }

    loadLogs();

    searchButton.addEventListener("click", () => {
        currentLogsPage = 1;
        loadLogs();
    });

    resetButton.addEventListener("click", () => {
        document.getElementById("filter-global").value = "";
        document.getElementById("filter-ip").value = "";
        document.getElementById("filter-username").value = "";
        document.getElementById("filter-status").value = "";
        document.getElementById("filter-severity").value = "";
        document.getElementById("filter-event-type").value = "";
        document.getElementById("filter-date-from").value = "";
        document.getElementById("filter-date-to").value = "";

        currentLogsPage = 1;
        loadLogs();
    });

    previousButton.addEventListener("click", () => {
        if (currentLogsPage > 1) {
            currentLogsPage--;
            loadLogs();
        }
    });

    nextButton.addEventListener("click", () => {
        currentLogsPage++;
        loadLogs();
    });
});

async function exportLogs() {
    const button = document.getElementById("export-logs-btn");

    const params = new URLSearchParams({
        source_ip: document.getElementById("filter-ip").value.trim(),
        username: document.getElementById("filter-username").value.trim(),
        status: document.getElementById("filter-status").value,
        severity: document.getElementById("filter-severity").value,
        event_type: document.getElementById("filter-event-type").value
    });

    const dateFrom = document.getElementById("filter-date-from").value;
    const dateTo = document.getElementById("filter-date-to").value;

    if (dateFrom) {
        params.append("date_from", new Date(dateFrom).toISOString());
    }

    if (dateTo) {
        params.append("date_to", new Date(dateTo).toISOString());
    }

    button.disabled = true;
    button.textContent = "Export en cours...";

    try {
        const response = await fetch(`/api/export?${params.toString()}`);

        if (!response.ok) {
            throw new Error("Erreur lors de l'export CSV");
        }

        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        const disposition = response.headers.get("Content-Disposition");
        const match = disposition && disposition.match(/filename="([^"]+)"/);

        link.href = url;
        link.download = match ? match[1] : "security_logs.csv";

        document.body.appendChild(link);
        link.click();
        link.remove();

        URL.revokeObjectURL(url);

    } catch (error) {
        console.error("Export error:", error);
        alert("Impossible d'exporter les logs.");
    } finally {
        button.disabled = false;
        button.innerHTML = '<i class="fas fa-download"></i> Export CSV';
    }
}

async function loadLogs() {
    const tableBody = document.getElementById("logs-table-body");
    if (!tableBody) return;

    const message = document.getElementById("logs-message");
    const count = document.getElementById("logs-count");

    message.textContent = "Chargement des événements...";
    tableBody.innerHTML = "";

    const params = new URLSearchParams({
        page: currentLogsPage,
        per_page: 10
    });

    const filters = {
        source_ip: document.getElementById("filter-ip").value.trim(),
        username: document.getElementById("filter-username").value.trim(),
        status: document.getElementById("filter-status").value,
        severity: document.getElementById("filter-severity").value,
        event_type: document.getElementById("filter-event-type").value
    };

    const globalSearch = document.getElementById("filter-global").value.trim();
    if (globalSearch) params.append("q", globalSearch);

    Object.entries(filters).forEach(([key, value]) => {
        if (value) params.append(key, value);
    });

    const dateFrom = document.getElementById("filter-date-from").value;
    const dateTo = document.getElementById("filter-date-to").value;

    if (dateFrom) {
        params.append("date_from", new Date(dateFrom).toISOString());
    }

    if (dateTo) {
        params.append("date_to", new Date(dateTo).toISOString());
    }

    try {
        const response = await fetch(`/api/search?${params.toString()}`);
        const data = await response.json();

        if (!response.ok || data.status !== "success") {
            throw new Error(data.message || "Erreur de recherche");
        }

        count.textContent = `${data.total} événement(s)`;

        if (!data.results.length) {
            message.textContent = "Aucun événement trouvé.";
        } else {
            message.textContent = "";
            renderLogs(data.results);
        }

        document.getElementById("page-info").textContent =
            `Page ${data.page} / ${data.total_pages}`;

        document.getElementById("previous-page").disabled =
            data.page <= 1;

        document.getElementById("next-page").disabled =
            data.page >= data.total_pages;

    } catch (error) {
        console.error("Logs error:", error);
        message.textContent = "Impossible de charger les événements.";
        count.textContent = "Erreur";
        document.getElementById("page-info").textContent =
            `Page ${currentLogsPage}`;
        document.getElementById("previous-page").disabled = true;
        document.getElementById("next-page").disabled = true;
    }
}

function renderLogs(logs) {
    const tableBody = document.getElementById("logs-table-body");

    tableBody.innerHTML = logs.map(log => {
        const date = log.timestamp || log["@timestamp"];

        return `
            <tr>
                <td>${escapeHTML(formatLogDate(date))}</td>
                <td>${escapeHTML(log.source_ip || "-")}</td>
                <td>${escapeHTML(log.username || "-")}</td>
                <td>${escapeHTML(log.event_type || "-")}</td>
                <td>${escapeHTML(log.action || "-")}</td>
                <td>
                    <span class="log-status status-${escapeHTML(log.status || "")}">
                        ${escapeHTML(log.status || "-")}
                    </span>
                </td>
                <td>
                    <span class="log-severity severity-${escapeHTML(log.severity || "")}">
                        ${escapeHTML(log.severity || "-")}
                    </span>
                </td>
                <td>${escapeHTML(log.message || "-")}</td>
            </tr>
        `;
    }).join("");
}

function formatLogDate(value) {
    if (!value) return "-";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) return "-";

    return date.toLocaleString("fr-FR");
}

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}


// UPLOAD PAGE

document.addEventListener("DOMContentLoaded", () => {
    const uploadForm = document.getElementById("upload-form");
    if (!uploadForm) return;

    const fileInput = document.getElementById("upload-file");
    const dropzone = document.getElementById("upload-dropzone");
    const selectButton = document.getElementById("select-file-btn");
    const removeButton = document.getElementById("remove-file-btn");
    const selectedFile = document.getElementById("selected-file");
    const submitButton = document.getElementById("upload-submit-btn");
    const result = document.getElementById("upload-result");
    const preview = document.getElementById("upload-preview");

    function selectFile(file) {
        if (!file) return;

        if (!/\.(csv|json|jsonl|txt)$/i.test(file.name)) {
            showUploadResult("Formats acceptés : CSV, JSON, JSONL et TXT.", false);
            fileInput.value = "";
            return;
        }

        fileInput.files = createFileList(file);
        document.getElementById("file-name").textContent = file.name;
        document.getElementById("file-size").textContent =
            `${(file.size / 1024).toFixed(2)} Ko`;

        selectedFile.hidden = false;
        submitButton.disabled = false;
        result.hidden = true;
        preview.textContent = "Aucun fichier importé pour le moment.";
    }

    function createFileList(file) {
        const transfer = new DataTransfer();
        transfer.items.add(file);
        return transfer.files;
    }

    function showUploadResult(message, success) {
        result.hidden = false;
        result.className = `upload-result ${success ? "success" : "error"}`;
        result.textContent = message;
    }

    function clearFile() {
        fileInput.value = "";
        selectedFile.hidden = true;
        submitButton.disabled = true;
    }

    selectButton.addEventListener("click", () => fileInput.click());

    fileInput.addEventListener("change", () => {
        selectFile(fileInput.files[0]);
    });

    removeButton.addEventListener("click", clearFile);

    dropzone.addEventListener("dragover", event => {
        event.preventDefault();
        dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("dragover");
    });

    dropzone.addEventListener("drop", event => {
        event.preventDefault();
        dropzone.classList.remove("dragover");
        selectFile(event.dataTransfer.files[0]);
    });

    uploadForm.addEventListener("submit", async event => {
        event.preventDefault();

        const file = fileInput.files[0];
        if (!file) return;

        const formData = new FormData();
        formData.append("file", file);

        submitButton.disabled = true;
        submitButton.textContent = "Importation en cours...";
        result.hidden = true;

        try {
            const response = await fetch("/api/upload", {
                method: "POST",
                body: formData
            });

            const data = await response.json();

            if (!response.ok || data.status !== "success") {
                throw new Error(data.message || "Échec de l'importation");
            }

            showUploadResult(
                `${data.message} — ${data.total_lines} lignes enregistrées.`,
                true
            );

            renderUploadPreview(data.preview || []);

            clearFile();

        } catch (error) {
            console.error("Upload error:", error);
            showUploadResult(error.message, false);
        } finally {
            submitButton.textContent = "Importer le fichier";
            submitButton.disabled = !fileInput.files.length;
        }
    });

    function renderUploadPreview(lines) {
        if (!lines.length) {
            preview.textContent = "Aucune ligne à afficher.";
            return;
        }

        const rows = lines.map(line => {
            const columns = line.split(",");
            return `<tr>${columns.map(column =>
                `<td>${escapeHTML(column)}</td>`
            ).join("")}</tr>`;
        });

        preview.innerHTML = `
            <table>
                <tbody>${rows.join("")}</tbody>
            </table>
        `;
    }
});


// ==========================
// ALERTS PAGE
// ==========================

document.addEventListener("DOMContentLoaded", () => {
    const tableBody = document.getElementById("alerts-table-body");
    if (!tableBody) return;

    const filter = document.getElementById("alerts-status-filter");
    const detectButton = document.getElementById("detect-alerts-btn");
    const message = document.getElementById("alerts-message");

    loadAlerts();

    filter.addEventListener("change", loadAlerts);


    detectButton.addEventListener("click", detectAlerts);
    tableBody.addEventListener("click", async event => {
        const button = event.target.closest(".close-alert-btn");
        if (!button) return;

        const alertId = button.dataset.id;

        if (!confirm("Voulez-vous vraiment fermer cette alerte ?")) {
            return;
        }

        button.disabled = true;

        try {
            const response = await fetch(
                `/api/alerts/${encodeURIComponent(alertId)}/close`,
                { method: "PATCH" }
            );

            const data = await response.json();

            if (!response.ok || data.status !== "success") {
                throw new Error(data.message || "Impossible de fermer l'alerte");
            }

            showAlertsMessage(data.message, "success");
            await loadAlerts();

        } catch (error) {
            showAlertsMessage(error.message, "error");
            button.disabled = false;
        }
    });

    async function loadAlerts() {
        message.textContent = "Chargement des alertes...";
        message.className = "";

        const status = filter.value;
        const url = status
            ? `/api/alerts?status=${encodeURIComponent(status)}`
            : "/api/alerts";

        try {
            const response = await fetch(url);
            const data = await response.json();

            if (!response.ok || data.status !== "success") {
                throw new Error(data.message || "Erreur de consultation");
            }

            const alerts = data.alerts || [];

            document.getElementById("alerts-count").textContent =
                `${data.count} alerte(s) affichée(s)`;

            if (!status) {
                document.getElementById("alerts-total").textContent = alerts.length;
                document.getElementById("alerts-open").textContent =
                    alerts.filter(alert => alert.status === "open").length;
                document.getElementById("alerts-closed").textContent =
                    alerts.filter(alert => alert.status === "closed").length;
            }

            renderAlerts(alerts);
            message.textContent = alerts.length ? "" : "Aucune alerte trouvée.";

        } catch (error) {
            console.error("Alerts error:", error);
            tableBody.innerHTML = `
                <tr><td colspan="7">Impossible de charger les alertes.</td></tr>
            `;
            document.getElementById("alerts-count").textContent = "Erreur";
            message.textContent = error.message;
            message.className = "error";
        }
    }

    function renderAlerts(alerts) {
        if (!alerts.length) {
            tableBody.innerHTML = `
                <tr><td colspan="7">Aucune alerte à afficher.</td></tr>
            `;
            return;
        }

        tableBody.innerHTML = alerts.map(alert => `
            <tr>
                <td>${escapeHTML(formatLogDate(alert.detected_at))}</td>
                <td>${escapeHTML(alert.source_ip || "-")}</td>
                <td>${escapeHTML(alert.alert_type || "-")}</td>
                <td>${escapeHTML(alert.failed_attempts ?? "-")}</td>
                <td>
                    <span class="log-severity severity-${escapeHTML(alert.severity || "")}">
                        ${escapeHTML(alert.severity || "-")}
                    </span>
                </td>
                <td>
                    <span class="alert-status ${escapeHTML(alert.status || "")}">
                        ${escapeHTML(alert.status || "-")}
                    </span>
                </td>
                <td>
                    ${alert.status === "open" ? `
                        <button class="alert-action-button close-alert-btn"
                                data-id="${escapeHTML(alert.id || "")}">
                            Fermer
                        </button>
                    ` : "-"}
                </td>
            </tr>
        `).join("");
    }

    async function detectAlerts() {
        detectButton.disabled = true;
        detectButton.textContent = "Détection en cours...";

        try {
            const response = await fetch("/api/alerts/detect", {
                method: "POST"
            });

            const data = await response.json();

            if (!response.ok || data.status !== "success") {
                throw new Error(data.message || "Erreur de détection");
            }

            showAlertsMessage(
                `${data.message} : ${data.detected_count} alerte(s) détectée(s).`,
                "success"
            );

            filter.value = "";
            await loadAlerts();

        } catch (error) {
            showAlertsMessage(error.message, "error");
        } finally {
            detectButton.disabled = false;
            detectButton.textContent = "🔍 Détecter les alertes";
        }
    }

    function showAlertsMessage(text, type) {
        message.textContent = text;
        message.className = type;
    }
});



// NOTIFICATIONS GLOBALES MONGODB
document.addEventListener("DOMContentLoaded", () => {
    const bell = document.getElementById("notification-bell");
    const dropdown = document.getElementById("notification-dropdown");
    const list = document.getElementById("notification-list");
    const countBadge = document.getElementById("notification-count");
    const total = document.getElementById("notification-total");

    if (!bell || !dropdown || !list || !countBadge || !total) return;

    let notifications = [];

    const escapeNotificationHTML = value => String(value ?? "").replace(
        /[&<>"']/g,
        char => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[char]
    );

    function renderNotifications() {
        const count = notifications.length;

        countBadge.textContent = count > 99 ? "99+" : count;
        countBadge.hidden = count === 0;
        total.textContent = `${count} non lue(s)`;

        if (count === 0) {
            list.innerHTML = '<p class="notification-empty">Aucune nouvelle notification</p>';
            return;
        }

        list.innerHTML = notifications.map(alert => {
            const id = escapeNotificationHTML(alert.id);
            const severity = escapeNotificationHTML(alert.severity || "Alerte");
            const ip = escapeNotificationHTML(
                alert.ip_address || alert.source_ip || alert.src_ip || "IP inconnue"
            );
            const type = escapeNotificationHTML(
                alert.alert_type || alert.type || alert.rule_name || "Activité suspecte"
            );
            const date = escapeNotificationHTML(
                alert.detected_at || alert.timestamp || ""
            );

            return `
                <button type="button" class="notification-item"
                        data-notification-id="${id}">
                    <strong>${severity} — ${type}</strong>
                    <small>Adresse IP : ${ip}</small>
                    <small>${date}</small>
                </button>
            `;
        }).join("");
    }

    async function loadNotifications() {
        try {
            const response = await fetch("/api/alerts/notifications");
            if (!response.ok) throw new Error(`HTTP ${response.status}`);

            const data = await response.json();
            notifications = data.notifications || [];
            renderNotifications();
        } catch (error) {
            console.error("Erreur chargement notifications :", error);
            list.innerHTML = '<p class="notification-empty">Impossible de charger les notifications</p>';
        }
    }

    bell.addEventListener("click", () => {
        dropdown.hidden = !dropdown.hidden;
        if (!dropdown.hidden) loadNotifications();
    });

    document.addEventListener("click", event => {
        if (!event.target.closest(".notification-wrapper")) {
            dropdown.hidden = true;
        }
    });

    list.addEventListener("click", async event => {
        const item = event.target.closest(".notification-item");
        if (!item) return;

        const alertId = item.dataset.notificationId;
        item.disabled = true;

        try {
            const response = await fetch(
                `/api/alerts/${encodeURIComponent(alertId)}/read`,
                { method: "PATCH" }
            );

            if (!response.ok) throw new Error(`HTTP ${response.status}`);

            notifications = notifications.filter(alert => alert.id !== alertId);
            renderNotifications();
            window.location.href = "/alerts";
        } catch (error) {
            console.error("Erreur lecture notification :", error);
            item.disabled = false;
            alert("Impossible de consulter cette notification.");
        }
    });

    // Une seule connexion WebSocket globale pour toutes les pages
    if (typeof io !== "undefined") {
        const socket = io();

        socket.on("connect", () => {
            console.log("WebSocket notifications connecté :", socket.id);
            loadNotifications();
        });

        socket.on("new_alerts", data => {
            console.log("Nouvelles alertes reçues :", data);
            loadNotifications();

            if (typeof loadAlerts === "function" &&
                document.getElementById("alerts-table-body")) {
                loadAlerts();
            }

            if (typeof showAlertsMessage === "function" &&
                document.getElementById("alerts-table-body")) {
                showAlertsMessage(
                    `${data.count || 0} nouvelle(s) alerte(s) reçue(s) en temps réel.`,
                    "success"
                );
            }
        });

        socket.on("connect_error", error => {
            console.error("Erreur WebSocket :", error.message);
        });
    } else {
        console.warn("Bibliothèque Socket.IO non disponible.");
    }

    loadNotifications();
});
