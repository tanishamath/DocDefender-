// DocDefender Popup Script - Enhanced with Scan Summaries

document.addEventListener('DOMContentLoaded', async () => {
    await loadSettings();
    await loadStats();
    await loadRecentScans();
    setupEventListeners();
    startRealtimeMonitoring();
});

function startRealtimeMonitoring() {
    // Storage change listener
    chrome.storage.onChanged.addListener((changes, namespace) => {
        if (namespace === 'local') {
            if (changes.stats) {
                console.log('📊 Popup: Stats changed');
                loadStats();
            }
            if (changes.recentScans) {
                console.log('📋 Popup: Recent scans changed');
                loadRecentScans();
            }
        }
    });

    // Polling every 2 seconds
    setInterval(() => {
        loadStats();
        loadRecentScans();
    }, 2000);

    console.log('✅ Popup real-time monitoring started');
}

// Load current settings
async function loadSettings() {
    try {
        const response = await chrome.runtime.sendMessage({ action: 'getSettings' });

        if (response) {
            document.getElementById('enableToggle').checked = response.enabled;
            document.getElementById('securityLevel').value = response.blockLevel;
            document.getElementById('scanTimeout').value = response.scanTimeout;

            updateStatusDisplay(response.enabled);
        }
    } catch (error) {
        console.error('Error loading settings:', error);
    }
}

// Update status display
function updateStatusDisplay(enabled) {
    const statusDot = document.getElementById('statusDot');
    const statusText = document.getElementById('statusText');
    const statusDescription = document.getElementById('statusDescription');

    if (enabled) {
        statusDot.className = 'status-dot active';
        statusText.textContent = 'Protection Active';
        statusDescription.textContent = 'Real-time scanning enabled for all downloads';
    } else {
        statusDot.className = 'status-dot inactive';
        statusText.textContent = 'Protection Disabled';
        statusDescription.textContent = 'Downloads are not being scanned - security risk!';
    }
}

// Load statistics
async function loadStats() {
            try {
                const result = await chrome.storage.local.get(['stats']);
                const stats = result.stats || { scansToday: 0, threatsBlocked: 0, totalScans: 0 };

                // Reset daily stats if it's a new day
                const today = new Date().toDateString();
                if (stats.lastReset !== today) {
                    stats.scansToday = 0;
                    stats.lastReset = today;
                    await chrome.storage.local.set({ stats });
                }

                const totalEl = document.getElementById('totalScans');
                const threatsEl = document.getElementById('threatsBlocked');
                const todayEl = document.getElementById('scansToday');

                if (totalEl) totalEl.textContent = stats.totalScans || 0;
                if (threatsEl) threatsEl.textContent = stats.threatsBlocked || 0;
                if (todayEl) todayEl.textContent = stats.scansToday || 0;

                console.log('📈 Settings stats loaded:', stats);
            } catch (error) {
                console.error('❌ Error loading stats:', error);
            }
        }
// Load recent scans with summaries
async function loadRecentScans() {
    try {
        const result = await chrome.storage.local.get(['recentScans']);
        const recentScans = result.recentScans || [];

        const scansList = document.getElementById('recentScansList');

        if (recentScans.length === 0) {
            scansList.innerHTML = '<div class="scan-item" style="opacity: 0.6; cursor: default;"><div class="scan-item-info"><span class="scan-filename">No recent scans</span></div></div>';
            return;
        }

        // Show last 3 scans
        const recentThree = recentScans.slice(-3).reverse();

        scansList.innerHTML = recentThree.map((scan, index) => {
            const iconClass = scan.is_safe ? 'scan-safe' :
                            (scan.recommendation === 'WARN' ? 'scan-warning' : 'scan-danger');

            const summaryClass = scan.is_safe ? 'safe' :
                               (scan.recommendation === 'WARN' ? 'warning' : 'danger');

            const summary = getScanSummary(scan);
            const scanIndex = recentScans.length - 1 - index;

            return `
                <div class="scan-item" data-scan-index="${scanIndex}">
                    <div class="scan-item-info">
                        <span class="scan-filename" title="${escapeHtml(scan.filename)}">${truncateFilename(scan.filename)}</span>
                        <span class="scan-summary ${summaryClass}">${summary}</span>
                    </div>
                    <div class="scan-result-icon ${iconClass}" title="${scan.is_safe ? 'Safe' : 'Threats detected'}"></div>
                </div>
            `;
        }).join('');

        // Add click handlers to open detailed view
        document.querySelectorAll('.scan-item[data-scan-index]').forEach(item => {
            item.addEventListener('click', async function() {
                const scanIndex = parseInt(this.getAttribute('data-scan-index'));
                await openScanDetails(recentScans[scanIndex]);
            });
        });

    } catch (error) {
        console.error('Error loading recent scans:', error);
    }
}

// Get scan summary text
function getScanSummary(scan) {
    if (scan.is_safe) {
        return '✓ Safe - No threats detected';
    }

    const riskCount = scan.risks ? scan.risks.length : 0;

    if (scan.recommendation === 'BLOCK') {
        return `⚠ Blocked - ${riskCount} risk${riskCount > 1 ? 's' : ''} found`;
    } else if (scan.recommendation === 'WARN') {
        return `⚠ Warning - ${riskCount} risk${riskCount > 1 ? 's' : ''} found`;
    }

    return `✓ Allowed with ${riskCount} warning${riskCount > 1 ? 's' : ''}`;
}

// Open scan details in new tab
async function openScanDetails(scan) {
    try {
        // Create a new tab with scan results
        const tab = await chrome.tabs.create({
            url: chrome.runtime.getURL('scan_result.html'),
            active: true
        });

        // Store the scan result for the new tab
        await chrome.storage.local.set({
            [`scanResult_${tab.id}`]: {
                downloadId: null, // No download action needed for past scans
                scanResult: scan.fullResult || {
                    filename: scan.filename,
                    is_safe: scan.is_safe,
                    recommendation: scan.recommendation,
                    risks: scan.risks || [],
                    file_size: scan.file_size || 0,
                    file_hash: scan.file_hash || 'N/A',
                    scan_time: scan.timestamp ? new Date(scan.timestamp).toISOString() : new Date().toISOString(),
                    confidence: scan.confidence || 'medium',
                    file_type_detected: scan.file_type_detected || 'Unknown'
                },
                timestamp: scan.timestamp || Date.now(),
                isHistorical: true // Flag to hide download buttons
            }
        });

    } catch (error) {
        console.error('Error opening scan details:', error);
        showNotification('Failed to open scan details', 'error');
    }
}

// Setup event listeners
function setupEventListeners() {
    // Enable/disable toggle
    document.getElementById('enableToggle').addEventListener('change', async (e) => {
        const enabled = e.target.checked;

        await chrome.runtime.sendMessage({
            action: 'updateSettings',
            settings: { enabled }
        });

        updateStatusDisplay(enabled);
        showNotification(enabled ? 'Protection enabled' : 'Protection disabled', enabled ? 'success' : 'warning');
    });

    // Security level change
    document.getElementById('securityLevel').addEventListener('change', async (e) => {
        await chrome.runtime.sendMessage({
            action: 'updateSettings',
            settings: { blockLevel: e.target.value }
        });

        showNotification(`Security level set to ${e.target.value}`, 'info');
    });

    // Scan timeout change
    document.getElementById('scanTimeout').addEventListener('change', async (e) => {
        await chrome.runtime.sendMessage({
            action: 'updateSettings',
            settings: { scanTimeout: parseInt(e.target.value) }
        });

        const seconds = parseInt(e.target.value) / 1000;
        showNotification(`Scan timeout set to ${seconds} seconds`, 'info');
    });

    // View logs button
    document.getElementById('viewLogsBtn').addEventListener('click', () => {
        chrome.tabs.create({
            url: chrome.runtime.getURL('logs.html')
        });
    });

    // Advanced settings button
    document.getElementById('settingsBtn').addEventListener('click', () => {
        chrome.tabs.create({
            url: chrome.runtime.getURL('settings.html')
        });
    });
}

// Utility functions
function truncateFilename(filename, maxLength = 25) {
    if (!filename || filename.length <= maxLength) return filename;

    const extension = filename.split('.').pop();
    const nameWithoutExt = filename.slice(0, filename.lastIndexOf('.'));
    const truncated = nameWithoutExt.slice(0, maxLength - extension.length - 4) + '...';

    return truncated + '.' + extension;
}

function escapeHtml(text) {
    if (!text) return '';
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.replace(/[&<>"']/g, m => map[m]);
}

function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.style.cssText = `
        position: fixed;
        top: 10px;
        right: 10px;
        padding: 10px 15px;
        border-radius: 5px;
        color: white;
        font-size: 0.8rem;
        z-index: 1000;
        opacity: 0;
        transition: opacity 0.3s ease;
    `;

    switch (type) {
        case 'success':
            notification.style.background = '#00b894';
            break;
        case 'warning':
            notification.style.background = '#fdcb6e';
            break;
        case 'error':
            notification.style.background = '#e17055';
            break;
        default:
            notification.style.background = '#6c5ce7';
    }

    notification.textContent = message;
    document.body.appendChild(notification);

    setTimeout(() => notification.style.opacity = '1', 100);

    setTimeout(() => {
        notification.style.opacity = '0';
        setTimeout(() => document.body.removeChild(notification), 300);
    }, 3000);
}

// Update stats and scans when storage changes
chrome.storage.onChanged.addListener((changes, namespace) => {
    if (namespace === 'local') {
        if (changes.stats) {
            loadStats();
        }
        if (changes.recentScans) {
            loadRecentScans();
        }
    }
});

// Refresh data every 30 seconds
setInterval(() => {
    loadStats();
    loadRecentScans();
}, 30000);