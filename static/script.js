
let threatChart = null;
let liveInterval = null;

// =====================================
// COMMON HELPERS
// =====================================

async function apiRequest(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || data.message || "Request failed");
    }

    return data;
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[char]);
}

function getActivity(prefix = "") {
    return {
        packet_count: Number(document.getElementById(prefix + "packet_count").value),
        bytes_transferred: Number(document.getElementById(prefix + "bytes_transferred").value),
        duration: Number(document.getElementById(prefix + "duration").value),
        failed_logins: Number(document.getElementById(prefix + "failed_logins").value),
        ports_accessed: Number(document.getElementById(prefix + "ports_accessed").value)
    };
}

function validateActivity(data) {
    return Object.values(data).every(v => Number.isFinite(v) && v >= 0)
        && data.duration > 0
        && data.ports_accessed <= 65535;
}

// =====================================
// SIDEBAR NAVIGATION
// =====================================

const menuButtons = document.querySelectorAll(".menu");
const pages = document.querySelectorAll(".page-section");

function showPage(pageId) {
    pages.forEach(page => page.classList.remove("active"));
    menuButtons.forEach(button => button.classList.remove("active"));

    const page = document.getElementById(pageId);
    const button = document.querySelector(`[data-target="${pageId}"]`);

    if (!page || !button) return;

    page.classList.add("active");
    button.classList.add("active");

    if (pageId === "dashboardPage") loadDashboard();
    if (pageId === "alertsPage") loadAlerts();

    if (pageId === "livePage") {
        loadLiveData();
        startLivePolling();
    } else {
        stopLivePolling();
    }
}

menuButtons.forEach(button => {
    button.addEventListener("click", () => {
        showPage(button.dataset.target);
    });
});

// =====================================
// DASHBOARD
// =====================================

async function loadDashboard() {
    try {
        const data = await apiRequest("/dashboard-data");

        document.getElementById("total").textContent = data.total_records ?? "--";
        document.getElementById("normal").textContent = data.normal ?? "--";
        document.getElementById("suspicious").textContent = data.suspicious ?? "--";
        document.getElementById("malicious").textContent = data.malicious ?? "--";

        document.getElementById("averageRisk").textContent =
            `${data.average_risk ?? "--"} / 100`;

        document.getElementById("minimumRisk").textContent = data.minimum_risk ?? "--";
        document.getElementById("maximumRisk").textContent = data.maximum_risk ?? "--";

        if (threatChart) threatChart.destroy();

        threatChart = new Chart(document.getElementById("threatChart"), {
            type: "doughnut",
            data: {
                labels: ["Normal", "Suspicious", "Malicious"],
                datasets: [{
                    data: [
                        data.normal ?? 0,
                        data.suspicious ?? 0,
                        data.malicious ?? 0
                    ],
                    backgroundColor: ["#35d49a", "#ffbf47", "#ff526f"]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        labels: { color: "#d9eaff" }
                    }
                }
            }
        });

    } catch (error) {
        console.error("Dashboard error:", error);
    }
}

// =====================================
// THREAT DETECTION
// =====================================

async function analyzeNetwork(payload) {
    return apiRequest("/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });
}

document.getElementById("predictionForm").addEventListener("submit", async function(e) {
    e.preventDefault();

    const box = document.getElementById("result");
    const payload = getActivity();

    if (!validateActivity(payload)) {
        box.textContent = "Enter valid network activity values.";
        return;
    }

    box.textContent = "Analyzing network activity...";

    try {
        const result = await analyzeNetwork(payload);

        box.innerHTML = `
            <h3>Threat Detection Report</h3>
            <p>Threat: <strong>${escapeHTML(result.threat)}</strong></p>
            <p>Confidence: ${escapeHTML(result.confidence)}%</p>
            <p>Risk Score: ${escapeHTML(result.risk_score)} / 100</p>
            <p>Risk Level: ${escapeHTML(result.risk_level)}</p>
            <p>Severity: ${escapeHTML(result.severity)}</p>

            <h3>Risk Factors</h3>
            <ul>${(result.risk_factors || []).map(f =>
                `<li>${escapeHTML(typeof f === "string" ? f : f.description)}</li>`
            ).join("")}</ul>

            <h3>Recommendations</h3>
            <ul>${(result.recommendations || []).map(r =>
                `<li>${escapeHTML(r)}</li>`
            ).join("")}</ul>
        `;

    } catch (error) {
        box.textContent = error.message;
    }
});

// =====================================
// RISK ASSESSMENT
// =====================================

document.getElementById("riskForm").addEventListener("submit", async function(e) {
    e.preventDefault();

    const box = document.getElementById("riskResult");
    const payload = getActivity("risk_");

    if (!validateActivity(payload)) {
        box.textContent = "Enter valid network activity values.";
        return;
    }

    box.textContent = "Calculating risk...";

    try {
        const result = await analyzeNetwork(payload);

        box.innerHTML = `
            <h3>Risk Assessment Report</h3>
            <p>Risk Score: <strong>${escapeHTML(result.risk_score)} / 100</strong></p>
            <p>Risk Level: <strong>${escapeHTML(result.risk_level)}</strong></p>
            <p>Severity: ${escapeHTML(result.severity)}</p>
            <p>Threat: ${escapeHTML(result.threat)}</p>

            <h3>Recommendations</h3>
            <ul>${(result.recommendations || []).map(r =>
                `<li>${escapeHTML(r)}</li>`
            ).join("")}</ul>
        `;

    } catch (error) {
        box.textContent = error.message;
    }
});

// =====================================
// SECURITY ALERTS
// =====================================

async function loadAlerts() {
    const box = document.getElementById("alertsList");
    const severity = document.getElementById("alertFilter").value;

    box.textContent = "Loading alerts...";

    try {
        const url = severity
            ? `/alerts?severity=${encodeURIComponent(severity)}`
            : "/alerts";

        const data = await apiRequest(url);
        const alerts = data.alerts || [];

        if (!alerts.length) {
            box.textContent = "No security alerts found.";
            return;
        }

        box.innerHTML = alerts.map(alert => `
            <div class="alert-item">
                <h3>${escapeHTML(alert.threat || "Security Alert")}</h3>
                <p>Severity: ${escapeHTML(alert.severity)}</p>
                <p>Risk Score: ${escapeHTML(alert.risk_score)}</p>
                <p>Time: ${escapeHTML(alert.timestamp)}</p>
            </div>
        `).join("");

    } catch (error) {
        box.textContent = error.message;
    }
}

document.getElementById("refreshAlerts").addEventListener("click", loadAlerts);
document.getElementById("alertFilter").addEventListener("change", loadAlerts);

// =====================================
// LIVE NETWORK MONITORING
// =====================================

function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(2) + " KB";
    return (bytes / 1048576).toFixed(2) + " MB";
}

async function startLiveMonitoring() {
    try {
        const result = await apiRequest("/live/start", {
            method: "POST"
        });

        document.getElementById("liveStatus").textContent = result.status;

        startLivePolling();
        loadLiveData();

    } catch (error) {
        alert("Capture error: " + error.message);
    }
}

async function stopLiveMonitoring() {
    try {
        await apiRequest("/live/stop", {
            method: "POST"
        });

        await loadLiveData();
        stopLivePolling();

    } catch (error) {
        alert("Stop error: " + error.message);
    }
}

// =====================================
// DISPLAY LIVE ANOMALIES
// =====================================

function displayAnomalies(anomalies) {
    const box = document.getElementById("liveAnomalies");

    if (!anomalies || anomalies.length === 0) {
        box.innerHTML = "<p>No anomalies detected yet.</p>";
        return;
    }

    box.innerHTML = anomalies.map(anomaly => `
        <div class="alert-item">
            <h3>⚠️ ${escapeHTML(anomaly.type)}</h3>
            <p><strong>Source IP:</strong> ${escapeHTML(anomaly.source_ip)}</p>
            <p>${escapeHTML(anomaly.description)}</p>
            <p><strong>Time:</strong> ${escapeHTML(anomaly.timestamp)}</p>
        </div>
    `).join("");
}

// =====================================
// FETCH LIVE MONITORING DATA
// =====================================

async function loadLiveData() {
    try {
        const data = await apiRequest("/live/data");

        document.getElementById("liveStatus").textContent = data.status;

        document.getElementById("livePackets").textContent =
            data.packet_count;

        document.getElementById("liveBytes").textContent =
            formatBytes(data.bytes_transferred);

        document.getElementById("livePorts").textContent =
            data.ports_accessed;

        // Display protocol distribution
        const protocols = data.protocols || {};

        document.getElementById("liveProtocols").innerHTML =
            Object.entries(protocols).map(([name, count]) =>
                `<p>${escapeHTML(name)}: <strong>${count}</strong></p>`
            ).join("");

        // Display captured packets
        const packets = data.packets || [];

        document.getElementById("livePacketList").innerHTML = packets.length
            ? `
                <div style="overflow-x:auto">
                <table>
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Source IP</th>
                            <th>Destination IP</th>
                            <th>Protocol</th>
                            <th>Destination Port</th>
                            <th>Size</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${packets.slice().reverse().map(packet => `
                            <tr>
                                <td>${escapeHTML(packet.timestamp)}</td>
                                <td>${escapeHTML(packet.source_ip)}</td>
                                <td>${escapeHTML(packet.destination_ip)}</td>
                                <td>${escapeHTML(packet.protocol)}</td>
                                <td>${escapeHTML(packet.destination_port ?? "--")}</td>
                                <td>${escapeHTML(packet.packet_size)} B</td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
                </div>
            `
            : "No packets captured yet.";

        // Display anomaly alerts
        displayAnomalies(data.anomalies);

        // Show packet capture errors, if any
        if (data.error) {
            document.getElementById("liveStatus").textContent = "ERROR";
            console.error("Packet capture error:", data.error);
        }

    } catch (error) {
        console.error("Live monitoring error:", error);
    }
}

// =====================================
// LIVE DATA POLLING
// =====================================

function startLivePolling() {
    if (liveInterval) return;

    liveInterval = setInterval(loadLiveData, 1000);
}

function stopLivePolling() {
    clearInterval(liveInterval);
    liveInterval = null;
}

// =====================================
// START / STOP BUTTONS
// =====================================

document.getElementById("startLiveBtn")
    .addEventListener("click", startLiveMonitoring);

document.getElementById("stopLiveBtn")
    .addEventListener("click", stopLiveMonitoring);

// =====================================
// INITIALIZE
// =====================================

showPage("dashboardPage");
