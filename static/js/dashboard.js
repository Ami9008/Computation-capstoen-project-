
const scanButton = document.getElementById("scanButton");
const scanStatus = document.getElementById("scanStatus");

async function runScan() {
    const configName = document.getElementById("configSelect").value;

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    scanStatus.textContent = "Analyzing cloud configuration...";

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                config_name: configName
            })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Security scan failed.");
        }

        displayResults(data);
        scanStatus.textContent =
            `Scan #${data.scan_id} completed successfully.`;

        await loadHistory();

    } catch (error) {
        scanStatus.textContent = `Error: ${error.message}`;
        console.error("Scan error:", error);

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Run Security Scan →";
    }
}

function displayResults(data) {
    const scan = data.scan;
    const risk = data.risk;

    document.getElementById("totalFindings").textContent =
        scan.total_findings;

    document.getElementById("riskScore").textContent =
        `${risk.risk_score}/100`;

    document.getElementById("riskLevel").textContent =
        risk.risk_level;

    document.getElementById("criticalCount").textContent =
        risk.severity_summary.CRITICAL;

    const findingsBody = document.getElementById("findingsBody");

    findingsBody.innerHTML = "";

    if (scan.findings.length === 0) {
        findingsBody.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    No security issues detected.
                </td>
            </tr>
        `;
        return;
    }

    scan.findings.forEach(finding => {
        const row = document.createElement("tr");

        const values = [
            finding.rule_id,
            finding.title,
            finding.resource,
            finding.severity,
            finding.recommendation
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");

            if (index === 3) {
                const badge = document.createElement("span");
                badge.className = `severity ${finding.severity}`;
                badge.textContent = finding.severity;
                cell.appendChild(badge);
            } else {
                cell.textContent = value;
            }

            row.appendChild(cell);
        });

        findingsBody.appendChild(row);
    });
}

async function loadHistory() {
    const historyBody = document.getElementById("historyBody");

    try {
        const response = await fetch("/api/history");
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Unable to load scan history.");
        }

        historyBody.innerHTML = "";

        if (data.history.length === 0) {
            historyBody.innerHTML = `
                <tr>
                    <td colspan="6" class="empty-state">
                        No previous scans found.
                    </td>
                </tr>
            `;
            return;
        }

        data.history.forEach(record => {
            const row = document.createElement("tr");

            const values = [
                record.id,
                record.cloud_provider,
                record.total_findings,
                record.risk_score,
                record.risk_level,
                record.scan_time
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value;
                row.appendChild(cell);
            });

            historyBody.appendChild(row);
        });

    } catch (error) {
        historyBody.innerHTML = `
            <tr>
                <td colspan="6" class="empty-state">
                    Unable to load scan history.
                </td>
            </tr>
        `;
        console.error("History error:", error);
    }
}

document.addEventListener("DOMContentLoaded", loadHistory);
