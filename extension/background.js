// DocDefender Background Script - SECURITY HARDENED
console.log('🚀 DocDefender starting...');

const BACKEND_URL = 'http://127.0.0.1:8000';
const EXTENSION_ID = chrome.runtime.id;

// Security: API key for backend authentication (in production, use secure storage)
const API_SECRET = generateSessionSecret();

// Security: Input validation constants
const SECURITY_LIMITS = {
  MAX_FILENAME_LENGTH: 255,
  MAX_URL_LENGTH: 2048,
  MAX_FILE_SIZE: 50 * 1024 * 1024,
  MAX_PENDING_DOWNLOADS: 50,
  SESSION_TIMEOUT: 10 * 60 * 1000 // 10 minutes
};

// Security: Generate session secret for this extension instance
function generateSessionSecret() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return Array.from(array, b => b.toString(16).padStart(2, '0')).join('');
}

// Security: Validate and sanitize filename
function sanitizeFilename(filename) {
  if (!filename || typeof filename !== 'string') {
    return 'unknown_file';
  }

  // Remove path traversal attempts
  filename = filename.replace(/[\/\\]/g, '_');

  // Remove null bytes and control characters
  filename = filename.replace(/[\x00-\x1F\x7F]/g, '');

  // Limit length
  if (filename.length > SECURITY_LIMITS.MAX_FILENAME_LENGTH) {
    const ext = filename.split('.').pop();
    const name = filename.substring(0, SECURITY_LIMITS.MAX_FILENAME_LENGTH - ext.length - 4);
    filename = name + '...' + ext;
  }

  return filename || 'sanitized_file';
}

// Security: Validate URL
// Security: Validate URL
// Security: Validate URL
// Security: Validate URL
function isValidUrl(url) {
  if (!url || typeof url !== 'string') return false;
  if (url.length > SECURITY_LIMITS.MAX_URL_LENGTH) return false;

  try {
    // Handle blob URLs and data URLs from local files
    if (url.startsWith('blob:') || url.startsWith('data:')) {
      console.log('âš ï¸ Blob/Data URL detected - allowing for local file access');
      return true;
    }

    // Handle file:// URLs (local files)
    if (url.startsWith('file://')) {
      console.log('âš ï¸ File URL detected - allowing for local file access');
      return true;
    }

    const parsed = new URL(url);
    // Allow http/https/file/blob/data protocols
    return ['http:', 'https:', 'file:', 'blob:', 'data:'].includes(parsed.protocol);
  } catch (e) {
    console.error('URL validation error:', e, 'URL:', url);
    return false;
  }
}
// Security: Validate message source
function isValidMessageSource(sender) {
  // Only accept messages from our own extension
  return sender.id === EXTENSION_ID;
}

// Test backend on startup
(async () => {
  try {
    const response = await fetch(`${BACKEND_URL}/health`, {
      signal: AbortSignal.timeout(5000)
    });
    if (response.ok) {
      const data = await response.json();
      console.log('✅ Backend connected:', data);
    }
  } catch (error) {
    console.error('❌ Backend offline - Start with: python main.py');
  }
})();

// Store bypassed downloads with expiry
const bypassedDownloads = new Map();
const pendingDownloads = new Map();
const scanWindows = new Map();

// Security: Clean up expired bypasses
setInterval(() => {
  const now = Date.now();
  for (const [key, data] of bypassedDownloads.entries()) {
    if (now - data.timestamp > 30000) {
      bypassedDownloads.delete(key);
    }
  }
}, 10000);

// Security: Enforce pending download limits
function addPendingDownload(id, data) {
  if (pendingDownloads.size >= SECURITY_LIMITS.MAX_PENDING_DOWNLOADS) {
    const oldest = Array.from(pendingDownloads.keys())[0];
    pendingDownloads.delete(oldest);
    console.warn('⚠️ Removed oldest pending download due to limit');
  }

  pendingDownloads.set(id, {
    ...data,
    timestamp: Date.now(),
    filename: sanitizeFilename(data.filename)
  });
}

// MAIN DOWNLOAD INTERCEPTOR
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  console.log('📥 DOWNLOAD DETECTED');
  console.log('ID:', downloadItem.id);
  console.log('Filename:', downloadItem.filename);

  // Security: Validate URL
  if (!isValidUrl(downloadItem.url)) {
    console.error('❌ Invalid download URL');
    return;
  }

  // Security: Check if bypassed
  const bypassKey = `${downloadItem.url}_${sanitizeFilename(downloadItem.filename)}`;
  if (bypassedDownloads.has(bypassKey)) {
    const bypassData = bypassedDownloads.get(bypassKey);
    if (Date.now() - bypassData.timestamp < 30000) {
      console.log('✅ User allowed this download - bypassing scan');
      bypassedDownloads.delete(bypassKey);
      return;
    }
  }

  // Extract and sanitize filename
  let filename = sanitizeFilename(
  downloadItem.filename ||
  downloadItem.suggestedFilename ||
  ''
);

// ⬇️ Added fix: fallback to URL parsing if filename empty
if (!filename || filename === 'unknown_file') {
  try {
    const urlObj = new URL(downloadItem.url);
    const lastPart = urlObj.pathname.split('/').pop();
    if (lastPart && lastPart.includes('.')) {
      filename = sanitizeFilename(lastPart);
      console.log('📄 Filename recovered from URL:', filename);
    } else {
      filename = 'unknown_file.pdf'; // default fallback for PDFs
    }
  } catch (e) {
    filename = 'unknown_file.pdf';
  }
}


  if (!filename) {
    try {
      const urlObj = new URL(downloadItem.url);
      filename = sanitizeFilename(urlObj.pathname.split('/').pop() || 'download');
    } catch (e) {
      filename = 'unknown_file';
    }
  }

  const extension = filename.toLowerCase().split('.').pop();
  const scannableTypes = ['pdf', 'doc', 'docx', 'rtf', 'exe', 'msi', 'bat', 'cmd', 'zip', 'rar'];

  if (!extension || !scannableTypes.includes(extension)) {
    console.log(`⭐ File type .${extension} not scannable - allowing download`);
    return;
  }

  console.log(`🔍 File type .${extension} requires scanning`);

  // CANCEL THE DOWNLOAD
  try {
    await chrome.downloads.cancel(downloadItem.id);
    console.log('✅ Download cancelled - starting scan...');
  } catch (error) {
    console.error('❌ Failed to cancel:', error);
    return;
  }

  // Store download info with sanitized data
  addPendingDownload(downloadItem.id, {
    url: downloadItem.url,
    filename: filename
  });

  // Start the scan
  try {
    await performScan(downloadItem, filename);
  } catch (error) {
    console.error('❌ Scan failed:', error);
    showErrorNotification(downloadItem, error.message);
  }
});

// PERFORM THE ACTUAL SCAN
async function performScan(downloadItem, sanitizedFilename) {
  console.log('🔬 Starting scan process...');

  const resultWindow = await chrome.windows.create({
    url: chrome.runtime.getURL('scan_result.html'),
    type: 'popup',
    width: 500,
    height: 700,
    focused: true
  });



  const tabId = resultWindow.tabs[0].id;
  scanWindows.set(downloadItem.id, {
    windowId: resultWindow.id,
    tabId: tabId,
    timestamp: Date.now()
  });

  await chrome.storage.local.set({
    [`scanStatus_${tabId}`]: {
      stage: 'downloading',
      message: 'Downloading file for analysis...',
      progress: 10,
      timestamp: Date.now()
    }
  });

  await new Promise(resolve => setTimeout(resolve, 1000));

  // Security: Validate URL again before fetch
  if (!isValidUrl(downloadItem.url)) {
    throw new Error('Invalid URL for download');
  }

  await updateStatus(tabId, 'downloading', 'Fetching file...', 20);

  // Security: Add timeout and size limit to fetch
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30000);

  try {
    const response = await fetch(downloadItem.url, {
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Download failed: ${response.status}`);
    }

    // Security: Check Content-Length before downloading
    const contentLength = response.headers.get('Content-Length');
    if (contentLength && parseInt(contentLength) > SECURITY_LIMITS.MAX_FILE_SIZE) {
      throw new Error('File too large (max 50MB)');
    }

    const blob = await response.blob();
    console.log('✅ File downloaded, size:', blob.size, 'bytes');

    // Security: Validate file size
    if (blob.size === 0) {
      throw new Error('Empty file - cannot scan');
    }

    if (blob.size > SECURITY_LIMITS.MAX_FILE_SIZE) {
      throw new Error('File too large (max 50MB)');
    }

    // Check backend health
    await updateStatus(tabId, 'analyzing', 'Connecting to scanner...', 30);

    try {
      const healthCheck = await fetch(`${BACKEND_URL}/health`, {
        signal: AbortSignal.timeout(5000)
      });

      if (!healthCheck.ok) {
        throw new Error('Backend not responding');
      }
    } catch (error) {
      throw new Error(`Backend offline: ${error.message}`);
    }

    // Prepare file for upload with sanitized filename
    const formData = new FormData();
    formData.append('file', blob, sanitizedFilename);

    // Show CIA Triad progress
    await updateStatus(tabId, 'cia_confidentiality', '🔒 Analyzing Confidentiality...', 40);
    await sleep(500);

    await updateStatus(tabId, 'cia_integrity', '✓ Verifying Integrity...', 55);
    await sleep(500);

    await updateStatus(tabId, 'cia_authenticity', '🔐 Validating Authenticity...', 70);
    await sleep(500);

    await updateStatus(tabId, 'threat_modeling', '🛡️ Threat Analysis...', 80);
    await sleep(500);

    await updateStatus(tabId, 'security_testing', '🔍 Security Testing...', 90);

    console.log('📤 Sending to backend for analysis...');

    // Security: Add session token to request
    const scanResponse = await fetch(`${BACKEND_URL}/scan`, {
      method: 'POST',
      body: formData,
      headers: {
        'X-Extension-Session': API_SECRET
      },
      signal: AbortSignal.timeout(30000)
    });

    if (!scanResponse.ok) {
      const errorText = await scanResponse.text().catch(() => 'Unknown error');
      throw new Error(`Scan failed: ${errorText}`);
    }

    const scanResult = await scanResponse.json();

    // Security: Validate scan result structure
    if (!scanResult || typeof scanResult !== 'object') {
      throw new Error('Invalid scan result from backend');
    }

    console.log('✅ Scan complete');

    await updateStatus(tabId, 'complete', '✅ Analysis Complete!', 100);
    await sleep(500);

    // Store result with sanitized data
    await chrome.storage.local.set({
      [`scanResult_${tabId}`]: {
        downloadId: downloadItem.id,
        scanResult: {
          ...scanResult,
          filename: sanitizedFilename // Use sanitized filename
        },
        timestamp: Date.now(),
        isHistorical: false
      }
    });

    await updateStats(scanResult);
    await chrome.storage.local.remove([`scanStatus_${tabId}`]);

    try {
      await chrome.tabs.sendMessage(tabId, {
        action: 'scanCompleted',
        scanResult: scanResult
      });
    } catch (e) {
      console.log('Tab will load result from storage');
    }


    // Show notification
    const notificationId = `scan_${downloadItem.id}`;
    chrome.notifications.create(notificationId, {
      type: 'basic',
      iconUrl: 'icons/icon48.png',
      title: 'DocDefender - Scan Complete',
      message: scanResult.is_safe
        ? `✅ ${sanitizedFilename} appears safe`
        : `⚠️ ${sanitizedFilename} has ${scanResult.risks?.length || 0} risk(s)`,
      requireInteraction: true,
      buttons: [
        { title: '👁️ View Details' },
        { title: scanResult.is_safe ? '✅ Allow' : '🚫 Block' }
      ],
      priority: 2
    });

    await chrome.storage.local.set({
      [`notification_${notificationId}`]: {
        downloadId: downloadItem.id,
        windowId: resultWindow.id,
        tabId: tabId,
        scanResult: scanResult
      }
    });

  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}

// Helper functions
async function updateStatus(tabId, stage, message, progress) {
  await chrome.storage.local.set({
    [`scanStatus_${tabId}`]: {
      stage, message, progress,
      timestamp: Date.now()
    }
  });
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function updateStats(scanResult) {
  try {
    const result = await chrome.storage.local.get(['stats', 'recentScans']);

    let stats = result.stats || {
      scansToday: 0,
      threatsBlocked: 0,
      totalScans: 0,
      lastReset: new Date().toDateString()
    };

    const today = new Date().toDateString();
    if (stats.lastReset !== today) {
      stats.scansToday = 0;
      stats.lastReset = today;
    }

    stats.scansToday++;
    stats.totalScans++;
    if (!scanResult.is_safe) {
      stats.threatsBlocked++;
    }

    let recentScans = result.recentScans || [];
    recentScans.push({
      filename: sanitizeFilename(scanResult.filename),
      is_safe: Boolean(scanResult.is_safe),
      recommendation: scanResult.recommendation,
      risks: Array.isArray(scanResult.risks) ? scanResult.risks : [],
      timestamp: Date.now(),
      confidence: scanResult.confidence,
      file_size: scanResult.file_size,
      file_hash: scanResult.file_hash,
      file_type_detected: scanResult.file_type_detected,
      fullResult: scanResult
    });

    if (recentScans.length > 100) {
      recentScans.shift();
    }

    await chrome.storage.local.set({ stats, recentScans });

  } catch (error) {
    console.error('Error updating stats:', error);
  }
}

function showErrorNotification(downloadItem, errorMessage) {
  const notificationId = `error_${downloadItem.id}_${Date.now()}`;

  chrome.notifications.create(notificationId, {
    type: 'basic',
    iconUrl: 'icons/icon48.png',
    title: 'DocDefender - Scan Error',
    message: errorMessage.includes('Backend')
      ? '❌ Backend not running!\n\nStart server: python main.py'
      : errorMessage,
    requireInteraction: true,
    buttons: [
      { title: '✅ Allow Download' },
      { title: '🚫 Block Download' }
    ],
    priority: 2
  });

  chrome.storage.local.set({
    [`errorNotification_${notificationId}`]: downloadItem.id
  });
}

// NOTIFICATION HANDLERS
chrome.notifications.onButtonClicked.addListener(async (notificationId, buttonIndex) => {
  if (notificationId.startsWith('error_')) {
    const result = await chrome.storage.local.get([`errorNotification_${notificationId}`]);
    const downloadId = result[`errorNotification_${notificationId}`];

    if (downloadId) {
      if (buttonIndex === 0) {
        allowDownload(downloadId);
      } else {
        blockDownload(downloadId);
      }
      chrome.storage.local.remove([`errorNotification_${notificationId}`]);
      chrome.notifications.clear(notificationId);
    }
    return;
  }

  if (notificationId.startsWith('scan_')) {
    const result = await chrome.storage.local.get([`notification_${notificationId}`]);
    const notifData = result[`notification_${notificationId}`];

    if (!notifData) return;

    if (buttonIndex === 0) {
      try {
        await chrome.windows.update(notifData.windowId, { focused: true });
      } catch (error) {
        console.log('Window already closed');
      }
    } else if (buttonIndex === 1) {
      if (notifData.scanResult.is_safe) {
        allowDownload(notifData.downloadId);
      } else {
        blockDownload(notifData.downloadId);
      }
      chrome.notifications.clear(notificationId);
    }
  }
});

chrome.notifications.onClicked.addListener(async (notificationId) => {
  if (notificationId.startsWith('scan_')) {
    const result = await chrome.storage.local.get([`notification_${notificationId}`]);
    const notifData = result[`notification_${notificationId}`];

    if (notifData?.windowId) {
      try {
        await chrome.windows.update(notifData.windowId, { focused: true });
      } catch (error) {
        console.log('Window already closed');
      }
    }
  }
});

// ALLOW/BLOCK FUNCTIONS
function allowDownload(downloadId) {
  const pending = pendingDownloads.get(downloadId);

  if (!pending) return;

  console.log('✅ User allowed download:', pending.filename);

  const bypassKey = `${pending.url}_${pending.filename}`;
  bypassedDownloads.set(bypassKey, { timestamp: Date.now() });

  // 🟢 FIXED: Trigger Save As with proper options
  chrome.downloads.download({
    url: pending.url,
    filename: pending.filename,
    saveAs: true,  // This will show the Save As dialog
    conflictAction: 'prompt'  // Prompt user if file exists
  }, (downloadId) => {
    if (chrome.runtime.lastError) {
      console.error('❌ Download error:', chrome.runtime.lastError);
      // Retry without saveAs if it fails
      chrome.downloads.download({
        url: pending.url,
        filename: pending.filename
      });
    } else {
      console.log('✅ Download started with Save As dialog:', downloadId);
    }
  });

  // Clean up
  pendingDownloads.delete(downloadId);

  const windowData = scanWindows.get(downloadId);
  if (windowData) {
    chrome.windows.remove(windowData.windowId).catch(() => {});
    scanWindows.delete(downloadId);
  }
}



function blockDownload(downloadId) {
  const pending = pendingDownloads.get(downloadId);

  if (pending) {
    console.log('🚫 User blocked download:', pending.filename);
    pendingDownloads.delete(downloadId);

    const windowData = scanWindows.get(downloadId);
    if (windowData) {
      chrome.windows.remove(windowData.windowId).catch(() => {});
      scanWindows.delete(downloadId);
    }
  }
}

// MESSAGE HANDLERS - WITH SECURITY VALIDATION
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Security: Validate message source
  if (!isValidMessageSource(sender)) {
    console.error('❌ Rejected message from untrusted source');
    sendResponse({ error: 'Unauthorized' });
    return false;
  }

  // Security: Validate message structure
  if (!message || typeof message !== 'object' || !message.action) {
    sendResponse({ error: 'Invalid message format' });
    return false;
  }

  console.log('📨 Message received:', message.action);

  if (message.action === 'allowDownload') {
    allowDownload(message.downloadId);
    sendResponse({ success: true });
    return true;
  }

  if (message.action === 'blockDownload') {
    blockDownload(message.downloadId);
    sendResponse({ success: true });
    return true;
  }

  if (message.action === 'getSettings') {
    chrome.storage.local.get(['enabled', 'scanTimeout', 'blockLevel'], (result) => {
      sendResponse({
        enabled: result.enabled !== undefined ? result.enabled : true,
        scanTimeout: result.scanTimeout || 30000,
        blockLevel: result.blockLevel || 'medium'
      });
    });
    return true;
  }

  if (message.action === 'updateSettings') {
    // Security: Validate settings object
    if (!message.settings || typeof message.settings !== 'object') {
      sendResponse({ error: 'Invalid settings' });
      return false;
    }

    chrome.storage.local.set(message.settings, () => {
      sendResponse({ success: true });
    });
    return true;
  }

  sendResponse({ error: 'Unknown action' });
  return false;
});

// INSTALLATION
chrome.runtime.onInstalled.addListener(async () => {
  console.log('✅ DocDefender installed');

  await chrome.storage.local.set({
    enabled: true,
    scanTimeout: 30000,
    blockLevel: 'medium',
    stats: {
      scansToday: 0,
      threatsBlocked: 0,
      totalScans: 0,
      lastReset: new Date().toDateString()
    }
  });
});

// Cleanup old pending downloads and scan windows
setInterval(() => {
  const now = Date.now();

  for (const [id, download] of pendingDownloads.entries()) {
    if (now - download.timestamp > SECURITY_LIMITS.SESSION_TIMEOUT) {
      console.log('⏰ Auto-allowing timed out download:', download.filename);
      allowDownload(id);
    }
  }

  for (const [id, windowData] of scanWindows.entries()) {
    if (now - windowData.timestamp > SECURITY_LIMITS.SESSION_TIMEOUT) {
      console.log('⏰ Closing abandoned scan window');
      chrome.windows.remove(windowData.windowId).catch(() => {});
      scanWindows.delete(id);
    }
  }
}, 60000);

console.log('✅ DocDefender loaded and ready!');