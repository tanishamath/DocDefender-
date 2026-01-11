// DocDefender Content Script - CIA Triad Security Enhanced
// Runs on all web pages to monitor download links

(function() {
    'use strict';

    // Prevent multiple injections
    if (window.docdefenderInjected) {
        return;
    }
    window.docdefenderInjected = true;

    // Security Configuration
    const SECURITY_CONFIG = {
        SCANNABLE_EXTENSIONS: ['pdf', 'doc', 'docx', 'rtf', 'exe', 'msi', 'bat', 'cmd', 'scr', 'zip', 'rar'],
        MAX_URL_LENGTH: 2048,
        NOTIFICATION_TIMEOUT: 5000,
        MAX_INDICATORS_PER_PAGE: 100
    };

    let indicatorCount = 0;

    // ============= INPUT VALIDATION =============

    function sanitizeText(text) {
        if (!text || typeof text !== 'string') return '';

        // Remove any script tags and dangerous content
        return text
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;')
            .trim()
            .substring(0, 500); // Limit length
    }

    function validateUrl(url) {
        if (!url || typeof url !== 'string') {
            return { valid: false };
        }

        // Check length
        if (url.length > SECURITY_CONFIG.MAX_URL_LENGTH) {
            return { valid: false };
        }

        try {
            const urlObj = new URL(url, window.location.origin);

            // Only allow http and https
            if (!['http:', 'https:'].includes(urlObj.protocol)) {
                return { valid: false };
            }

            return { valid: true, url: urlObj.href };
        } catch (e) {
            return { valid: false };
        }
    }

    function getFileExtension(url) {
        if (!url) return '';

        try {
            const urlObj = new URL(url, window.location.origin);
            const pathname = urlObj.pathname;
            const match = pathname.match(/\.([a-zA-Z0-9]+)(?:\?|#|$)/);
            return match ? match[1].toLowerCase() : '';
        } catch (e) {
            return '';
        }
    }

    // ============= INITIALIZATION =============

    function init() {
        console.log('DocDefender content script loaded');

        // Monitor download links
        monitorDownloadLinks();

        // Watch for dynamic content
        observePageChanges();

        // Listen for messages from background script
        chrome.runtime.onMessage.addListener(handleMessage);
    }

    // ============= MESSAGE HANDLING =============

    function handleMessage(message, sender, sendResponse) {
        // Validate message structure
        if (!message || typeof message !== 'object') {
            sendResponse({ error: 'Invalid message' });
            return;
        }

        try {
            switch (message.action) {
                case 'showScanResult':
                    if (message.result && typeof message.result === 'object') {
                        showInPageNotification(message.result);
                        sendResponse({ success: true });
                    } else {
                        sendResponse({ error: 'Invalid result data' });
                    }
                    break;

                case 'updateIndicators':
                    updateSecurityIndicators();
                    sendResponse({ success: true });
                    break;

                default:
                    sendResponse({ error: 'Unknown action' });
            }
        } catch (error) {
            console.error('Error handling message:', error);
            sendResponse({ error: 'Message handling failed' });
        }

        return true;
    }

    // ============= IN-PAGE NOTIFICATION =============

    function showInPageNotification(result) {
        // Validate result object
        if (!result || typeof result !== 'object') {
            console.error('Invalid notification result');
            return;
        }

        // Remove any existing notification
        const existing = document.getElementById('docdefender-notification');
        if (existing) {
            existing.remove();
        }

        // Create notification overlay with sanitized content
        const overlay = document.createElement('div');
        overlay.id = 'docdefender-notification';

        const isSafe = Boolean(result.is_safe);
        const filename = sanitizeText(result.filename || 'Unknown file');
        const riskCount = Array.isArray(result.risks) ? result.risks.length : 0;

        // Build HTML using text content (not innerHTML for security)
        overlay.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            max-width: 350px;
            background: ${isSafe ? '#d4edda' : '#f8d7da'};
            border: 1px solid ${isSafe ? '#c3e6cb' : '#f5c6cb'};
            color: ${isSafe ? '#155724' : '#721c24'};
            padding: 15px;
            border-radius: 8px;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.2);
            z-index: 2147483647;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            font-size: 14px;
            line-height: 1.4;
            animation: slideIn 0.3s ease-out;
        `;

        // Create content safely
        const contentDiv = document.createElement('div');
        contentDiv.style.cssText = 'display: flex; align-items: flex-start; gap: 10px;';

        const icon = document.createElement('div');
        icon.style.fontSize = '20px';
        icon.textContent = isSafe ? '✅' : '⚠️';

        const textDiv = document.createElement('div');
        textDiv.style.flex = '1';

        const title = document.createElement('strong');
        title.textContent = 'DocDefender Scan Complete';

        const filenameSpan = document.createElement('span');
        filenameSpan.style.cssText = 'font-size: 12px; opacity: 0.8; display: block;';
        filenameSpan.textContent = filename;

        const message = document.createElement('div');
        message.textContent = isSafe
            ? 'File appears safe to download'
            : `${riskCount} security risk(s) detected`;

        textDiv.appendChild(title);
        textDiv.appendChild(document.createElement('br'));
        textDiv.appendChild(filenameSpan);
        textDiv.appendChild(document.createElement('br'));
        textDiv.appendChild(message);

        const closeBtn = document.createElement('button');
        closeBtn.textContent = '×';
        closeBtn.style.cssText = `
            background: none;
            border: none;
            font-size: 18px;
            cursor: pointer;
            color: inherit;
            padding: 0;
            width: 20px;
            height: 20px;
            display: flex;
            align-items: center;
            justify-content: center;
        `;
        closeBtn.onclick = () => overlay.remove();

        contentDiv.appendChild(icon);
        contentDiv.appendChild(textDiv);
        contentDiv.appendChild(closeBtn);
        overlay.appendChild(contentDiv);

        // Add CSS animation if not already present
        if (!document.getElementById('docdefender-styles')) {
            const style = document.createElement('style');
            style.id = 'docdefender-styles';
            style.textContent = `
                @keyframes slideIn {
                    from { transform: translateX(100%); opacity: 0; }
                    to { transform: translateX(0); opacity: 1; }
                }
            `;
            document.head.appendChild(style);
        }

        // Add to page safely
        try {
            document.body.appendChild(overlay);

            // Auto-remove after timeout
            setTimeout(() => {
                if (overlay.parentNode) {
                    overlay.style.animation = 'slideIn 0.3s ease-out reverse';
                    setTimeout(() => {
                        if (overlay.parentNode) {
                            overlay.remove();
                        }
                    }, 300);
                }
            }, SECURITY_CONFIG.NOTIFICATION_TIMEOUT);
        } catch (error) {
            console.error('Error showing notification:', error);
        }
    }

    // ============= SECURITY INDICATORS =============

    function updateSecurityIndicators() {
        const indicators = document.querySelectorAll('.docdefender-indicator');
        indicators.forEach(indicator => {
            indicator.textContent = '🛡️';
            indicator.title = 'DocDefender will scan this file';
        });
    }

    // ============= DOWNLOAD LINK MONITORING =============

    function monitorDownloadLinks() {
        const downloadLinks = document.querySelectorAll('a[href], a[download]');
        let processed = 0;

        downloadLinks.forEach(link => {
            // Enforce indicator limit
            if (processed >= SECURITY_CONFIG.MAX_INDICATORS_PER_PAGE) {
                return;
            }

            const href = link.getAttribute('href') || link.getAttribute('download') || '';

            if (shouldMonitorLink(href)) {
                addSecurityIndicator(link);
                link.addEventListener('click', handleDownloadClick, true);
                processed++;
            }
        });

        indicatorCount = processed;
    }

    function shouldMonitorLink(href) {
        if (!href) return false;

        // Validate URL
        const validation = validateUrl(href);
        if (!validation.valid) return false;

        // Check file extension
        const extension = getFileExtension(href);
        if (SECURITY_CONFIG.SCANNABLE_EXTENSIONS.includes(extension)) {
            return true;
        }

        // Check for download patterns
        return href.includes('download') ||
               href.includes('attachment') ||
               /\.(pdf|doc|exe)$/i.test(href);
    }

    function addSecurityIndicator(link) {
        // Don't add indicator if already present
        if (link.querySelector('.docdefender-indicator')) {
            return;
        }

        const indicator = document.createElement('span');
        indicator.className = 'docdefender-indicator';
        indicator.textContent = '🛡️';
        indicator.title = 'DocDefender will scan this file';
        indicator.style.cssText = `
            margin-left: 5px;
            font-size: 12px;
            opacity: 0.7;
            display: inline-block;
            user-select: none;
        `;

        try {
            link.appendChild(indicator);
        } catch (error) {
            console.error('Error adding indicator:', error);
        }
    }

    function handleDownloadClick(event) {
        try {
            const link = event.target.closest('a');
            if (!link) return;

            const href = link.getAttribute('href') || link.getAttribute('download') || '';

            console.log('DocDefender: Download link clicked:', sanitizeText(href).substring(0, 50));

            showScanningIndicator(link);
        } catch (error) {
            console.error('Error handling click:', error);
        }
    }

    function showScanningIndicator(link) {
        try {
            const indicator = link.querySelector('.docdefender-indicator');
            if (indicator) {
                indicator.textContent = '⏳';
                indicator.title = 'DocDefender is scanning...';

                // Reset after 5 seconds
                setTimeout(() => {
                    indicator.textContent = '🛡️';
                    indicator.title = 'DocDefender will scan this file';
                }, 5000);
            }
        } catch (error) {
            console.error('Error updating indicator:', error);
        }
    }

    // ============= DOM OBSERVATION =============

    function observePageChanges() {
        const observer = new MutationObserver(mutations => {
            // Throttle processing
            if (indicatorCount >= SECURITY_CONFIG.MAX_INDICATORS_PER_PAGE) {
                return;
            }

            let shouldProcess = false;

            mutations.forEach(mutation => {
                if (mutation.type === 'childList' && mutation.addedNodes.length > 0) {
                    shouldProcess = true;
                }
            });

            if (shouldProcess) {
                processNewNodes(mutations);
            }
        });

        try {
            observer.observe(document.body, {
                childList: true,
                subtree: true
            });
        } catch (error) {
            console.error('Error setting up observer:', error);
        }
    }

    function processNewNodes(mutations) {
        mutations.forEach(mutation => {
            if (mutation.type === 'childList') {
                mutation.addedNodes.forEach(node => {
                    if (node.nodeType === Node.ELEMENT_NODE) {
                        try {
                            // Check if the added node contains download links
                            const links = node.querySelectorAll ?
                                node.querySelectorAll('a[href], a[download]') : [];

                            links.forEach(link => {
                                if (indicatorCount >= SECURITY_CONFIG.MAX_INDICATORS_PER_PAGE) {
                                    return;
                                }

                                const href = link.getAttribute('href') || link.getAttribute('download') || '';
                                if (shouldMonitorLink(href)) {
                                    addSecurityIndicator(link);
                                    link.addEventListener('click', handleDownloadClick, true);
                                    indicatorCount++;
                                }
                            });

                            // Also check if the node itself is a download link
                            if (node.tagName === 'A') {
                                if (indicatorCount >= SECURITY_CONFIG.MAX_INDICATORS_PER_PAGE) {
                                    return;
                                }

                                const href = node.getAttribute('href') || node.getAttribute('download') || '';
                                if (shouldMonitorLink(href)) {
                                    addSecurityIndicator(node);
                                    node.addEventListener('click', handleDownloadClick, true);
                                    indicatorCount++;
                                }
                            }
                        } catch (error) {
                            console.error('Error processing node:', error);
                        }
                    }
                });
            }
        });
    }

    // ============= FORM MONITORING =============

    function monitorFormSubmissions() {
        document.addEventListener('submit', (event) => {
            try {
                const form = event.target;
                const action = form.getAttribute('action') || '';

                // Validate action URL
                if (action && shouldMonitorLink(action)) {
                    console.log('DocDefender: Download form submitted');
                }
            } catch (error) {
                console.error('Error monitoring form:', error);
            }
        });
    }

    // ============= INITIALIZATION =============

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    monitorFormSubmissions();

})();