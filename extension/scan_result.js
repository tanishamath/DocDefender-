// DocDefender Scan Result - Enhanced with Full Technical Details
let downloadId = null;
let scanData = null;
let isHistorical = false;
let currentTabId = null;
let progressInterval = null;

// Security: Enhanced HTML sanitization
function escapeHtml(text) {
  if (!text) return '';
  if (typeof text !== 'string') text = String(text);

  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;',
    '/': '&#x2F;',
    '`': '&#x60;',
    '=': '&#x3D;'
  };

  return text.replace(/[&<>"'`=\/]/g, char => map[char]);
}

// Security: Create safe element
function createSafeElement(tagName, text, className) {
  const el = document.createElement(tagName);
  if (className) el.className = className;
  if (text) el.textContent = text;
  return el;
}

// Security: Validate data structure
function validateScanResult(result) {
  if (!result || typeof result !== 'object') return false;
  if (!result.filename || typeof result.filename !== 'string') return false;
  if (typeof result.is_safe !== 'boolean') return false;
  if (!result.recommendation || typeof result.recommendation !== 'string') return false;
  return true;
}

const STAGE_CONFIG = {
  'downloading': { icon: '📥', check: 'download', title: 'Downloading file...', progress: 15 },
  'cia_confidentiality': { icon: '🔒', check: 'confidentiality', title: 'Analyzing Confidentiality', progress: 35 },
  'cia_integrity': { icon: '✓', check: 'integrity', title: 'Verifying Integrity', progress: 50 },
  'cia_authenticity': { icon: '🔏', check: 'authenticity', title: 'Validating Authenticity', progress: 65 },
  'threat_modeling': { icon: '🛡️', check: 'threats', title: 'Running Threat Analysis', progress: 80 },
  'security_testing': { icon: '🔍', check: 'security', title: 'Security Testing', progress: 90 },
  'complete': { icon: '✅', check: null, title: 'Analysis Complete!', progress: 100 }
};

document.addEventListener('DOMContentLoaded', async () => {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTabId = tabs[0].id;

    const resultKey = `scanResult_${currentTabId}`;
    const statusKey = `scanStatus_${currentTabId}`;

    const stored = await chrome.storage.local.get([resultKey, statusKey]);

    if (stored[resultKey]) {
      scanData = stored[resultKey];
      downloadId = scanData.downloadId;
      isHistorical = scanData.isHistorical || false;

      if (validateScanResult(scanData.scanResult)) {
        displayScanResult(scanData.scanResult, isHistorical);
      } else {
        showError('Invalid scan data structure');
      }
      return;
    }

    if (stored[statusKey]) {
      showScanningStatus(stored[statusKey]);
      startProgressMonitoring();
      return;
    }

    await waitAndRetry();

  } catch (error) {
    console.error('Error:', error);
    showError('Failed to load scan data: ' + escapeHtml(error.message));
  }
});

function startProgressMonitoring() {
  const statusKey = `scanStatus_${currentTabId}`;
  const resultKey = `scanResult_${currentTabId}`;

  chrome.storage.onChanged.addListener((changes, namespace) => {
    if (namespace !== 'local') return;

    if (changes[statusKey]) {
      const newStatus = changes[statusKey].newValue;
      if (newStatus) updateProgressUI(newStatus);
    }

    if (changes[resultKey] && changes[resultKey].newValue) {
      if (progressInterval) {
        clearInterval(progressInterval);
        progressInterval = null;
      }
      const resultData = changes[resultKey].newValue;
      if (validateScanResult(resultData.scanResult)) {
        displayScanResult(resultData.scanResult, resultData.isHistorical || false);
      } else {
        showError('Invalid scan result received');
      }
    }
  });

  progressInterval = setInterval(async () => {
    try {
      const stored = await chrome.storage.local.get([statusKey, resultKey]);

      if (stored[resultKey]) {
        clearInterval(progressInterval);
        progressInterval = null;
        const resultData = stored[resultKey];
        if (validateScanResult(resultData.scanResult)) {
          displayScanResult(resultData.scanResult, resultData.isHistorical || false);
        } else {
          showError('Invalid scan result structure');
        }
        return;
      }

      if (stored[statusKey]) updateProgressUI(stored[statusKey]);
    } catch (error) {
      console.error('Polling error:', error);
    }
  }, 300);
}

function updateProgressUI(status) {
  const { stage, message, progress } = status;

  const progressBar = document.getElementById('progressBar');
  const progressPercent = document.getElementById('progressPercent');
  const progressMessage = document.getElementById('progressMessage');
  const progressIcon = document.getElementById('progressIcon');
  const currentStep = document.getElementById('currentStep');

  if (progressBar && typeof progress === 'number' && progress >= 0 && progress <= 100) {
    progressBar.style.width = progress + '%';
  }

  if (progressPercent && typeof progress === 'number') {
    progressPercent.textContent = progress + '%';
  }

  if (progressMessage && message) {
    progressMessage.textContent = escapeHtml(message);
  }

  const stageConfig = STAGE_CONFIG[stage];
  if (stageConfig) {
    if (progressIcon) progressIcon.textContent = stageConfig.icon;
    if (currentStep) currentStep.textContent = stageConfig.title;
  }

  if (stageConfig && stageConfig.check) {
    const checkId = `check-${stageConfig.check}`;
    const checkElement = document.getElementById(checkId);

    if (checkElement) {
      checkElement.classList.remove('pending', 'completed');
      checkElement.classList.add('active');

      const statusBadge = checkElement.querySelector('.check-status');
      if (statusBadge) {
        statusBadge.textContent = 'Checking...';
        statusBadge.className = 'check-status checking';
      }

      const icon = checkElement.querySelector('.check-icon');
      if (icon) icon.classList.add('spinner');

      const allChecks = ['download', 'confidentiality', 'integrity', 'authenticity', 'threats', 'security'];
      const currentIndex = allChecks.indexOf(stageConfig.check);

      for (let i = 0; i < currentIndex; i++) {
        const prevCheck = document.getElementById(`check-${allChecks[i]}`);
        if (prevCheck) {
          prevCheck.classList.remove('pending', 'active');
          prevCheck.classList.add('completed');
          const prevIcon = prevCheck.querySelector('.check-icon');
          if (prevIcon) prevIcon.classList.remove('spinner');
          const prevStatus = prevCheck.querySelector('.check-status');
          if (prevStatus) {
            prevStatus.textContent = 'Complete';
            prevStatus.className = 'check-status complete';
          }
        }
      }
    }
  }
}

async function waitAndRetry() {
  let attempts = 0;
  const maxAttempts = 30;

  const checkInterval = setInterval(async () => {
    attempts++;

    try {
      const resultKey = `scanResult_${currentTabId}`;
      const statusKey = `scanStatus_${currentTabId}`;
      const stored = await chrome.storage.local.get([resultKey, statusKey]);

      if (stored[resultKey]) {
        clearInterval(checkInterval);
        if (progressInterval) clearInterval(progressInterval);
        scanData = stored[resultKey];
        downloadId = scanData.downloadId;
        isHistorical = scanData.isHistorical || false;
        if (validateScanResult(scanData.scanResult)) {
          displayScanResult(scanData.scanResult, isHistorical);
        } else {
          showError('Invalid scan result structure');
        }
        return;
      }

      if (stored[statusKey]) {
        showScanningStatus(stored[statusKey]);
        if (!progressInterval) startProgressMonitoring();
      }

      if (attempts >= maxAttempts) {
        clearInterval(checkInterval);
        if (progressInterval) clearInterval(progressInterval);
        showError('Scan data not available - timeout');
      }
    } catch (error) {
      console.error('Error checking data:', error);
    }
  }, 500);
}

function showScanningStatus(status) {
  const progressView = document.getElementById('progress-view');
  if (!progressView) return;
  progressView.style.display = 'block';
  updateProgressUI(status);
}

function displayScanResult(result, isHistorical = false) {
  document.getElementById('progress-view').style.display = 'none';
  const container = document.getElementById('scan-result');
  container.style.display = 'block';

  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }

  if (isHistorical) {
    const histBanner = createSafeElement('div', '📜 Historical scan result - view only');
    histBanner.style.cssText = 'padding: 15px; margin-bottom: 20px; border-radius: 8px; background: #d1ecf1; color: #0c5460; border: 1px solid #bee5eb;';
    container.appendChild(histBanner);
  }

  // Status Banner
  const statusClass = result.is_safe ? 'safe' : 'unsafe';
  const statusIcon = result.is_safe ? '✓' : '⚠';
  const statusText = result.is_safe ? 'File Appears Safe' : 'Security Risks Detected';

  const statusBanner = document.createElement('div');
  statusBanner.className = `status-banner ${statusClass}`;

  const statusIconEl = createSafeElement('div', statusIcon, 'status-icon');
  const statusTextEl = createSafeElement('div', statusText);
  const recommendBadge = createSafeElement('div', result.recommendation,
    `recommendation-badge recommendation-${result.recommendation.toLowerCase()}`);

  statusBanner.appendChild(statusIconEl);
  statusBanner.appendChild(statusTextEl);
  statusBanner.appendChild(recommendBadge);
  container.appendChild(statusBanner);

  // CIA Score Card
  if (result.cia_triad) {
    const ciaCard = renderCIAScoreCard(result.cia_triad);
    container.appendChild(ciaCard);
  }

  // File Info
  const fileInfo = renderFileInfo(result);
  container.appendChild(fileInfo);

  // CIA Principles with FULL details
  if (result.cia_triad) {
    if (result.cia_triad.confidentiality) {
      const confPrinciple = renderCIAPrincipleDetailed(result.cia_triad.confidentiality, '🔒', '#3498db');
      container.appendChild(confPrinciple);
    }

    if (result.cia_triad.integrity) {
      const intPrinciple = renderCIAPrincipleDetailed(result.cia_triad.integrity, '✓', '#2ecc71');
      container.appendChild(intPrinciple);
    }

    if (result.cia_triad.authenticity) {
      const authPrinciple = renderCIAPrincipleDetailed(result.cia_triad.authenticity, '🔏', '#9b59b6');
      container.appendChild(authPrinciple);
    }
  }

  // Risks Section
  if (result.risks && Array.isArray(result.risks) && result.risks.length > 0) {
    const risksSection = renderRisksSection(result.risks, result.recommendation);
    container.appendChild(risksSection);
  }

  // Threat Modeling - ENHANCED
  if (result.threat_modeling) {
    const threatSection = renderThreatModelingDetailed(result.threat_modeling);
    container.appendChild(threatSection);
  }

  // Security Testing - ENHANCED
  if (result.security_testing) {
    const vulnSection = renderSecurityTestingDetailed(result.security_testing);
    container.appendChild(vulnSection);
  }

  // Action Buttons
  const actionButtons = document.createElement('div');
  actionButtons.className = 'action-buttons';

  const closeBtn = document.createElement('button');
  closeBtn.className = 'btn btn-close';
  closeBtn.textContent = 'Close Window';
  closeBtn.id = 'closeBtn';
  closeBtn.addEventListener('click', () => window.close());

  actionButtons.appendChild(closeBtn);
  container.appendChild(actionButtons);
}

function renderCIAScoreCard(cia) {
  const score = typeof cia.overall_score === 'number' ? cia.overall_score : 0;

  const card = document.createElement('div');
  card.className = 'cia-score-card';

  const title = createSafeElement('div', '🔐 CIA Triad Security Score', 'cia-score-title');
  const scoreVal = createSafeElement('div', `${score}/100`, 'cia-score-value');
  const subtitle = createSafeElement('div', 'Confidentiality · Integrity · Authenticity');
  subtitle.style.opacity = '0.9';

  card.appendChild(title);
  card.appendChild(scoreVal);
  card.appendChild(subtitle);

  const pillars = document.createElement('div');
  pillars.className = 'cia-pillars';

  const confPillar = createCIAPillar('🔒', 'Confidentiality', cia.confidentiality?.score || 0);
  const intPillar = createCIAPillar('✓', 'Integrity', cia.integrity?.score || 0);
  const authPillar = createCIAPillar('🔏', 'Authenticity', cia.authenticity?.score || 0);

  pillars.appendChild(confPillar);
  pillars.appendChild(intPillar);
  pillars.appendChild(authPillar);

  card.appendChild(pillars);
  return card;
}

function createCIAPillar(icon, name, score) {
  const pillar = document.createElement('div');
  pillar.className = 'cia-pillar';

  const iconEl = createSafeElement('div', icon, 'cia-pillar-icon');
  const nameEl = createSafeElement('div', name, 'cia-pillar-name');
  const scoreEl = createSafeElement('div', String(score), 'cia-pillar-score');

  pillar.appendChild(iconEl);
  pillar.appendChild(nameEl);
  pillar.appendChild(scoreEl);

  return pillar;
}

function renderFileInfo(result) {
  const fileInfo = document.createElement('div');
  fileInfo.className = 'file-info';

  const addRow = (label, value) => {
    const row = document.createElement('div');
    row.className = 'file-info-row';

    const strong = createSafeElement('strong', label + ':');
    const span = createSafeElement('span', value);

    if (label === 'Filename') {
      span.className = 'filename-display';
    } else if (label === 'SHA-256 Hash') {
      span.style.cssText = 'font-family: monospace; font-size: 0.75rem; word-break: break-all;';
    }

    row.appendChild(strong);
    row.appendChild(span);
    fileInfo.appendChild(row);
  };

  addRow('Filename', escapeHtml(result.filename));
  addRow('File Size', formatFileSize(result.file_size));
  addRow('File Type', escapeHtml(result.file_type_detected || 'Unknown'));
  addRow('Scan Time', new Date(result.scan_time).toLocaleString());
  addRow('SHA-256 Hash', escapeHtml(result.file_hash || 'N/A'));

  return fileInfo;
}

// ENHANCED: CIA Principle with full technical details
function renderCIAPrincipleDetailed(principle, icon, color) {
  const container = document.createElement('div');
  container.className = 'cia-principle';

  const header = document.createElement('div');
  header.className = 'cia-header';
  header.style.borderBottomColor = color;

  const headerContent = document.createElement('div');
  headerContent.className = 'cia-header-content';

  const headerLeft = document.createElement('div');
  headerLeft.className = 'cia-header-left';

  const iconEl = createSafeElement('div', icon, 'cia-icon');
  const titleGroup = document.createElement('div');
  titleGroup.className = 'cia-title-group';

  const h3 = createSafeElement('h3', principle.principle);
  const description = createSafeElement('p', principle.description, 'cia-description');

  titleGroup.appendChild(h3);
  titleGroup.appendChild(description);
  headerLeft.appendChild(iconEl);
  headerLeft.appendChild(titleGroup);

  const headerRight = document.createElement('div');
  headerRight.className = 'cia-header-right';

  const scoreEl = createSafeElement('div', String(principle.score || 0), 'cia-score');
  scoreEl.style.color = color;

  const severityBadge = createSafeElement('div', principle.risk_level,
    `severity-badge severity-${principle.risk_level.toLowerCase()}`);

  headerRight.appendChild(scoreEl);
  headerRight.appendChild(severityBadge);

  headerContent.appendChild(headerLeft);
  headerContent.appendChild(headerRight);
  header.appendChild(headerContent);

  // Body with findings
  const body = document.createElement('div');
  body.className = 'cia-body';

  if (principle.findings && Array.isArray(principle.findings)) {
    principle.findings.forEach(finding => {
      const findingItem = renderFinding(finding);
      body.appendChild(findingItem);
    });
  }

  // Technical Details Section - ENHANCED
  if (principle.technical_details && Array.isArray(principle.technical_details) && principle.technical_details.length > 0) {
    const techSection = document.createElement('div');
    techSection.className = 'technical-details';

    const techTitle = createSafeElement('div', '🔬 Technical Details', 'technical-title');
    techSection.appendChild(techTitle);

    principle.technical_details.forEach(detail => {
      const techItem = createSafeElement('div', escapeHtml(String(detail)), 'tech-item');
      techSection.appendChild(techItem);
    });

    body.appendChild(techSection);
  }

  // Hash Results (for Integrity)
  if (principle.hash_results && Object.keys(principle.hash_results).length > 0) {
    const hashDisplay = document.createElement('div');
    hashDisplay.className = 'hash-display';

    const hashTitle = createSafeElement('div', '🔐 Cryptographic Hashes', 'hash-title');
    hashDisplay.appendChild(hashTitle);

    Object.entries(principle.hash_results).forEach(([algo, hash]) => {
      const hashRow = document.createElement('div');
      hashRow.className = 'hash-row';

      const label = createSafeElement('span', algo + ': ', 'hash-label');
      const value = document.createTextNode(escapeHtml(String(hash)));

      hashRow.appendChild(label);
      hashRow.appendChild(value);
      hashDisplay.appendChild(hashRow);
    });

    body.appendChild(hashDisplay);
  }

  // Signature Information (for Authenticity)
  if (principle.signature_found !== undefined) {
    const sigInfo = document.createElement('div');
    sigInfo.className = 'technical-details';
    sigInfo.style.background = principle.signature_valid ? '#d4edda' : '#f8d7da';
    sigInfo.style.color = principle.signature_valid ? '#155724' : '#721c24';

    const sigTitle = createSafeElement('div', '🔏 Digital Signature Analysis', 'technical-title');
    sigInfo.appendChild(sigTitle);

    const sigFound = createSafeElement('div', `Signature Present: ${principle.signature_found ? 'Yes' : 'No'}`, 'tech-item');
    sigInfo.appendChild(sigFound);

    if (principle.signature_found) {
      const sigValid = createSafeElement('div', `Signature Valid: ${principle.signature_valid ? 'Yes ✓' : 'No ✗'}`, 'tech-item');
      sigInfo.appendChild(sigValid);
    }

    body.appendChild(sigInfo);
  }

  container.appendChild(header);
  container.appendChild(body);
  return container;
}

function renderFinding(finding) {
  const statusClass = finding.status.toLowerCase();
  const iconMap = {
    'pass': '✓',
    'fail': '✗',
    'warn': '⚠',
    'info': 'ℹ',
    'error': '❌'
  };

  const item = document.createElement('div');
  item.className = `finding-item ${statusClass}`;

  const header = document.createElement('div');
  header.className = 'finding-header';

  const icon = createSafeElement('div', iconMap[statusClass] || '•', 'finding-icon');

  const content = document.createElement('div');
  content.className = 'finding-content';

  const title = createSafeElement('div', escapeHtml(finding.check), 'finding-title');
  const detail = createSafeElement('div', escapeHtml(finding.detail), 'finding-detail');

  content.appendChild(title);
  content.appendChild(detail);

  header.appendChild(icon);
  header.appendChild(content);
  item.appendChild(header);

  if (finding.recommendation) {
    const recommendation = document.createElement('div');
    recommendation.className = 'finding-recommendation';

    const strong = createSafeElement('strong', 'Recommendation: ');
    const text = document.createTextNode(escapeHtml(finding.recommendation));

    recommendation.appendChild(strong);
    recommendation.appendChild(text);
    item.appendChild(recommendation);
  }

  if (finding.algorithm || finding.hashes) {
    const algo = document.createElement('div');
    algo.className = 'finding-algorithm';

    if (finding.algorithm) {
      const algoText = createSafeElement('div', `Algorithm: ${escapeHtml(finding.algorithm)}`);
      algo.appendChild(algoText);
    }

    if (finding.hashes) {
      Object.entries(finding.hashes).forEach(([key, value]) => {
        const hashText = createSafeElement('div', `${escapeHtml(key)}: ${escapeHtml(String(value)).substring(0, 32)}...`);
        hashText.style.fontFamily = 'monospace';
        hashText.style.fontSize = '0.75rem';
        algo.appendChild(hashText);
      });
    }

    item.appendChild(algo);
  }

  return item;
}

function renderRisksSection(risks, recommendation) {
  const section = document.createElement('div');
  section.className = 'risks-section';

  const title = createSafeElement('div', '⚠️ Detected Issues', 'section-title');
  section.appendChild(title);

  risks.forEach(risk => {
    const riskClass = recommendation === 'BLOCK' ? 'danger' : '';
    const riskItem = createSafeElement('div', escapeHtml(String(risk)), `risk-item ${riskClass}`);
    section.appendChild(riskItem);
  });

  return section;
}

// ENHANCED: Threat Modeling with full STRIDE details
function renderThreatModelingDetailed(tm) {
  if (!tm.threats || !Array.isArray(tm.threats) || tm.threats.length === 0) {
    return document.createDocumentFragment();
  }

  const section = document.createElement('div');
  section.className = 'threat-section';

  const header = document.createElement('div');
  header.className = 'threat-header';

  const h3 = createSafeElement('h3', '🛡️ Threat Modeling (STRIDE)');
  const count = createSafeElement('span', String(tm.threat_count || 0), 'threat-count');

  header.appendChild(h3);
  header.appendChild(count);
  section.appendChild(header);

  // Methodology Info
  const methodInfo = document.createElement('div');
  methodInfo.style.cssText = 'margin-bottom: 15px; padding: 10px; background: rgba(255,152,0,0.1); border-radius: 6px; font-size: 0.9rem;';
  methodInfo.textContent = `Methodology: ${escapeHtml(tm.methodology || 'STRIDE')} | Risk Level: ${escapeHtml(tm.risk_level || 'Unknown')}`;
  section.appendChild(methodInfo);

  // Attack Surfaces
  if (tm.attack_surfaces && Array.isArray(tm.attack_surfaces) && tm.attack_surfaces.length > 0) {
    const surfacesDiv = document.createElement('div');
    surfacesDiv.style.cssText = 'margin-bottom: 15px; padding: 12px; background: #fff3e0; border-radius: 8px;';

    const surfacesTitle = createSafeElement('strong', '🎯 Attack Surfaces: ');
    surfacesDiv.appendChild(surfacesTitle);

    const surfacesList = createSafeElement('span', tm.attack_surfaces.join(', '));
    surfacesDiv.appendChild(surfacesList);

    section.appendChild(surfacesDiv);
  }

  // Each Threat Type
  tm.threats.forEach(threat => {
    const threatItem = document.createElement('div');
    threatItem.className = 'threat-item';

    const threatTitle = document.createElement('div');
    threatTitle.className = 'threat-title';

    const typeSpan = createSafeElement('span', `${escapeHtml(threat.type)} (${escapeHtml(threat.category)})`);
    const severityBadge = createSafeElement('span', threat.severity, `severity-badge severity-${threat.severity.toLowerCase()}`);

    threatTitle.appendChild(typeSpan);
    threatTitle.appendChild(severityBadge);
    threatItem.appendChild(threatTitle);

    const countInfo = createSafeElement('div', `Findings: ${threat.count}`, 'finding-detail');
    threatItem.appendChild(countInfo);

    // All findings for this threat
    if (threat.findings && Array.isArray(threat.findings)) {
      threat.findings.forEach(finding => {
        const findingDiv = document.createElement('div');
        findingDiv.style.cssText = 'margin: 10px 0; padding: 10px; background: rgba(255,255,255,0.5); border-radius: 6px;';

        const findingText = createSafeElement('div', `🔍 ${escapeHtml(finding.finding)}`, 'threat-finding');
        findingDiv.appendChild(findingText);

        if (finding.impact) {
          const impactDiv = createSafeElement('div', `Impact: ${escapeHtml(finding.impact)}`, 'threat-impact');
          findingDiv.appendChild(impactDiv);
        }

        if (finding.mitigation) {
          const mitigationDiv = createSafeElement('div', `Mitigation: ${escapeHtml(finding.mitigation)}`, 'threat-mitigation');
          findingDiv.appendChild(mitigationDiv);
        }

        findingDiv.appendChild(findingDiv);
      });
    }

    section.appendChild(threatItem);
  });

  // Technical Findings
  if (tm.technical_details && Array.isArray(tm.technical_details) && tm.technical_details.length > 0) {
    const techDiv = document.createElement('div');
    techDiv.className = 'technical-details';

    const techTitle = createSafeElement('div', '🔬 Technical Findings', 'technical-title');
    techDiv.appendChild(techTitle);

    tm.technical_details.forEach(detail => {
      const techItem = createSafeElement('div', escapeHtml(String(detail)), 'tech-item');
      techDiv.appendChild(techItem);
    });

    section.appendChild(techDiv);
  }

  return section;
}

// ENHANCED: Security Testing with full Burp Suite details
function renderSecurityTestingDetailed(st) {
  if (!st.vulnerabilities || !Array.isArray(st.vulnerabilities) || st.vulnerabilities.length === 0) {
    return document.createDocumentFragment();
  }

  const section = document.createElement('div');
  section.className = 'vuln-section';

  const header = document.createElement('div');
  header.className = 'vuln-header';

  const h3 = createSafeElement('h3', '🔒 Security Testing (Burp Suite Analysis)');
  const count = createSafeElement('span', String(st.vulnerability_count || 0), 'vuln-count');

  header.appendChild(h3);
  header.appendChild(count);
  section.appendChild(header);

  // Methodology Info
  const methodInfo = document.createElement('div');
  methodInfo.style.cssText = 'margin-bottom: 15px; padding: 10px; background: rgba(233,30,99,0.1); border-radius: 6px; font-size: 0.9rem;';
  methodInfo.textContent = `Methodology: ${escapeHtml(st.methodology || 'Burp Suite')} | Risk Level: ${escapeHtml(st.risk_level || 'Unknown')}`;
  section.appendChild(methodInfo);

  // Each Vulnerability
  st.vulnerabilities.forEach(vuln => {
    const vulnItem = document.createElement('div');
    vulnItem.className = 'vuln-item';

    const vulnTitle = document.createElement('div');
    vulnTitle.className = 'vuln-title';

    const typeSpan = createSafeElement('span', escapeHtml(vuln.type));
    const severityBadge = createSafeElement('span', vuln.severity, `severity-badge severity-${vuln.severity.toLowerCase()}`);

    vulnTitle.appendChild(typeSpan);
    vulnTitle.appendChild(severityBadge);
    vulnItem.appendChild(vulnTitle);

    const vulnDescription = createSafeElement('div', escapeHtml(vuln.description), 'vuln-description');
    vulnItem.appendChild(vulnDescription);

    // Burp Test Info
    if (vuln.burp_test) {
      const burpTest = document.createElement('div');
      burpTest.style.cssText = 'margin-top: 8px; padding: 8px; background: #e7f3ff; border-radius: 6px; font-size: 0.85rem; color: #0c5460;';
      burpTest.textContent = `🔍 Burp Test: ${escapeHtml(vuln.burp_test)}`;
      vulnItem.appendChild(burpTest);
    }

    // Recommendation
    if (vuln.recommendation) {
      const recommendation = document.createElement('div');
      recommendation.className = 'finding-recommendation';

      const strong = createSafeElement('strong', 'Recommendation: ');
      const text = document.createTextNode(escapeHtml(vuln.recommendation));

      recommendation.appendChild(strong);
      recommendation.appendChild(text);
      vulnItem.appendChild(recommendation);
    }

    section.appendChild(vulnItem);
  });

  // Technical Findings
  if (st.technical_findings && Array.isArray(st.technical_findings) && st.technical_findings.length > 0) {
    const techDiv = document.createElement('div');
    techDiv.className = 'technical-details';

    const techTitle = createSafeElement('div', '🔬 Technical Findings', 'technical-title');
    techDiv.appendChild(techTitle);

    st.technical_findings.forEach(finding => {
      const techItem = createSafeElement('div', escapeHtml(String(finding)), 'tech-item');
      techDiv.appendChild(techItem);
    });

    section.appendChild(techDiv);
  }

  return section;
}

function showError(message) {
  if (progressInterval) {
    clearInterval(progressInterval);
    progressInterval = null;
  }

  document.getElementById('progress-view').style.display = 'none';
  const scanResult = document.getElementById('scan-result');
  scanResult.style.display = 'block';

  while (scanResult.firstChild) {
    scanResult.removeChild(scanResult.firstChild);
  }

  const errorDiv = document.createElement('div');
  errorDiv.style.cssText = 'padding: 15px; margin-bottom: 20px; border-radius: 8px; background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb;';

  const errorStrong = createSafeElement('strong', 'Error: ');
  const errorText = document.createTextNode(escapeHtml(message));

  errorDiv.appendChild(errorStrong);
  errorDiv.appendChild(errorText);
  scanResult.appendChild(errorDiv);

  const btnContainer = document.createElement('div');
  btnContainer.style.cssText = 'text-align: center; margin-top: 20px;';

  const closeBtn = document.createElement('button');
  closeBtn.className = 'btn btn-close';
  closeBtn.id = 'closeErrorBtn';
  closeBtn.textContent = 'Close';
  closeBtn.addEventListener('click', () => window.close());

  btnContainer.appendChild(closeBtn);
  scanResult.appendChild(btnContainer);
}

function formatFileSize(bytes) {
  if (!bytes || typeof bytes !== 'number') return '0 Bytes';
  const sizes = ['Bytes', 'KB', 'MB', 'GB'];
  const i = parseInt(Math.floor(Math.log(bytes) / Math.log(1024)));
  return Math.round(bytes / Math.pow(1024, i) * 100) / 100 + ' ' + sizes[i];
}

// Add toggle functionality for collapsible sections
function setupCollapsibleSections() {
  document.querySelectorAll('.collapsible').forEach(header => {
    header.addEventListener('click', function() {
      const content = this.nextElementSibling;
      const icon = this.querySelector('.collapse-icon');

      if (content && content.classList.contains('collapsible-content')) {
        content.classList.toggle('expanded');
        if (icon) {
          icon.classList.toggle('expanded');
        }
      }
    });
  });
}

// Call this after rendering the result
document.addEventListener('click', (e) => {
  if (e.target.closest('.collapsible')) {
    const header = e.target.closest('.collapsible');
    const content = header.nextElementSibling;
    const icon = header.querySelector('.collapse-icon');

    if (content && content.classList.contains('collapsible-content')) {
      content.classList.toggle('expanded');
      if (icon) {
        icon.classList.toggle('expanded');
      }
    }
  }
});