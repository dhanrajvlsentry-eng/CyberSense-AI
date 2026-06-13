const BACKEND_URL = 'http://127.0.0.1:5000';

// Global State
let authToken = localStorage.getItem('cybersense_token') || null;
let currentUsername = localStorage.getItem('cybersense_user') || null;
let liveMonitorInterval = null;
let threatChartInstance = null;
let severityChartInstance = null;

// ============================================================================
// AUTHENTICATION LOGIC
// ============================================================================
document.getElementById('btn-login').addEventListener('click', () => handleAuth('login'));
document.getElementById('btn-register').addEventListener('click', () => handleAuth('register'));
document.getElementById('btn-logout').addEventListener('click', handleLogout);

document.getElementById('link-register').addEventListener('click', (e) => {
    e.preventDefault();
    document.getElementById('login-form-container').classList.add('hidden');
    document.getElementById('register-form-container').classList.remove('hidden');
    document.getElementById('login-error').classList.remove('visible');
});

document.getElementById('link-login').addEventListener('click', (e) => {
    e.preventDefault();
    document.getElementById('register-form-container').classList.add('hidden');
    document.getElementById('login-form-container').classList.remove('hidden');
    document.getElementById('login-error').classList.remove('visible');
});

async function handleAuth(action) {
    const prefix = action === 'login' ? '' : 'reg-';
    const username = document.getElementById(`${prefix}username`).value.trim();
    const password = document.getElementById(`${prefix}password`).value;
    const errorDiv = document.getElementById('login-error');

    if (!username || !password) {
        showError("Please fill in all fields");
        return;
    }

    try {
        const response = await fetch(`${BACKEND_URL}/${action}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            authToken = data.token;
            currentUsername = data.username;
            localStorage.setItem('cybersense_token', authToken);
            localStorage.setItem('cybersense_user', currentUsername);
            
            initApp();
        } else {
            showError(data.error || "Authentication failed");
        }
    } catch (err) {
        showError("Cannot connect to server. Is the backend running?");
    }
}

function showError(msg) {
    const errorDiv = document.getElementById('login-error');
    errorDiv.innerText = msg;
    errorDiv.classList.remove('visible');
    void errorDiv.offsetWidth; // Trigger reflow
    errorDiv.classList.add('visible');
}

async function handleLogout() {
    if (authToken) {
        await fetch(`${BACKEND_URL}/logout`, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
    }
    authToken = null;
    currentUsername = null;
    localStorage.removeItem('cybersense_token');
    localStorage.removeItem('cybersense_user');
    
    if(liveMonitorInterval) clearInterval(liveMonitorInterval);
    
    document.getElementById('app-container').classList.add('locked');
    document.getElementById('login-overlay').classList.remove('hidden');
}

// Check initial auth state
if (authToken) {
    initApp();
}

function initApp() {
    document.getElementById('login-overlay').classList.add('hidden');
    document.getElementById('app-container').classList.remove('locked');
    
    // Set UI user info
    document.getElementById('user-display-name').innerText = currentUsername;
    document.getElementById('user-avatar').innerText = currentUsername.charAt(0).toUpperCase();
    
    // Load initial data
    loadDashboard();
    
    // Start live monitor polling
    if(liveMonitorInterval) clearInterval(liveMonitorInterval);
    liveMonitorInterval = setInterval(fetchLiveFeed, 3500); // Check every 3.5s
}

// ============================================================================
// NAVIGATION LOGIC
// ============================================================================
const navLinks = document.querySelectorAll('.nav-links li');
const views = document.querySelectorAll('.view');

navLinks.forEach(link => {
    link.addEventListener('click', (e) => {
        e.preventDefault();
        navLinks.forEach(l => l.classList.remove('active'));
        views.forEach(v => v.classList.remove('active'));
        
        link.classList.add('active');
        const viewId = link.querySelector('a').id.replace('nav-', 'view-');
        document.getElementById(viewId).classList.add('active');

        if(viewId === 'view-dashboard') loadDashboard();
        if(viewId === 'view-history') loadHistory();
    });
});

// Helper for authenticated fetch
async function authFetch(url, options = {}) {
    if (!options.headers) options.headers = {};
    options.headers['Authorization'] = `Bearer ${authToken}`;
    
    const res = await fetch(url, options);
    if (res.status === 401) {
        handleLogout();
        throw new Error("Unauthorized");
    }
    return res;
}

// ============================================================================
// CHAT & AI INVESTIGATOR
// ============================================================================
const sendBtn = document.getElementById('send-btn');
const chatInput = document.getElementById('chat-input');
const messagesDiv = document.getElementById('chat-messages');
const typingIndicator = document.getElementById('typing-indicator');
const followUpContainer = document.getElementById('follow-up-prompts');

sendBtn.addEventListener('click', sendMessage);
chatInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') sendMessage();
});

async function sendMessage(textOverride = null) {
    const text = typeof textOverride === 'string' ? textOverride : chatInput.value.trim();
    if (!text) return;

    appendMessage(text, 'user');
    chatInput.value = '';
    followUpContainer.classList.add('hidden');

    // Show loading UI
    messagesDiv.appendChild(typingIndicator);
    typingIndicator.classList.add('visible');
    messagesDiv.scrollTop = messagesDiv.scrollHeight;
    
    document.getElementById('result-placeholder').classList.remove('hidden');
    document.getElementById('result-content').classList.add('hidden');
    document.getElementById('result-placeholder').innerText = "AI analyzing threat telemetry...";

    try {
        const response = await authFetch(`${BACKEND_URL}/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: text })
        });
        
        const data = await response.json();
        
        // Hide typing indicator
        typingIndicator.classList.remove('visible');
        
        // Render markdown-like conversational response
        let formattedReply = data.ai_response
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/\n/g, '<br>');
            
        appendMessage(formattedReply, 'bot');
        
        // Setup follow up prompts
        followUpContainer.innerHTML = '';
        if(data.follow_up_prompts && data.follow_up_prompts.length > 0) {
            data.follow_up_prompts.forEach(p => {
                const btn = document.createElement('button');
                btn.className = 'follow-up-btn';
                btn.innerText = p;
                btn.onclick = () => sendMessage(p);
                followUpContainer.appendChild(btn);
            });
            followUpContainer.classList.remove('hidden');
        }
        
        updatePredictionPanel(data);

    } catch (err) {
        if(err.message === "Unauthorized") return;
        typingIndicator.classList.remove('visible');
        appendMessage('Error: Cannot connect to AI engine.', 'bot');
        document.getElementById('result-placeholder').innerText = "Connection error.";
    }
}

function appendMessage(htmlContent, sender) {
    const div = document.createElement('div');
    div.classList.add('message', sender);
    div.innerHTML = htmlContent;
    messagesDiv.appendChild(div);
    messagesDiv.scrollTop = messagesDiv.scrollHeight;
}

function updatePredictionPanel(data) {
    document.getElementById('result-placeholder').classList.add('hidden');
    const content = document.getElementById('result-content');
    content.classList.remove('hidden');
    
    document.getElementById('res-attack').innerText = data.attack_type;
    document.getElementById('res-desc').innerText = data.description;
    
    if(data.attack_type === "Normal Traffic") {
        document.getElementById('res-mitigation').innerText = "No action required. Standard monitoring active.";
    } else {
        document.getElementById('res-mitigation').innerText = data.mitigation || "Consult security protocols.";
    }
    
    // Indicators
    const indList = document.getElementById('res-indicators');
    indList.innerHTML = '';
    data.indicators_found.forEach(ind => {
        const li = document.createElement('li');
        li.innerText = ind;
        indList.appendChild(li);
    });
    
    // Confidence Meter
    const confVal = Math.round(data.confidence);
    document.getElementById('res-confidence-val').innerText = `${confVal}%`;
    const confFill = document.getElementById('res-confidence-fill');
    confFill.style.width = `${confVal}%`;
    
    // Severity Badge setup
    const badge = document.getElementById('res-badge');
    badge.innerText = data.severity.toUpperCase();
    badge.className = `badge ${data.severity.toLowerCase()}`;
    
    // Prob distribution
    const probList = document.getElementById('prob-list');
    probList.innerHTML = '';
    
    if(data.probabilities && Object.keys(data.probabilities).length > 0) {
        let count = 0;
        for(const [type, prob] of Object.entries(data.probabilities)) {
            if(count >= 4) break; // only show top 4
            const pVal = Math.round(prob);
            
            const div = document.createElement('div');
            div.className = 'prob-item';
            div.innerHTML = `
                <div class="prob-label">${type}</div>
                <div class="prob-bar-bg">
                    <div class="prob-bar-fill" style="width: ${pVal}%"></div>
                </div>
                <div class="prob-value">${pVal}%</div>
            `;
            probList.appendChild(div);
            count++;
        }
        document.getElementById('prob-distribution').classList.remove('hidden');
    } else {
        document.getElementById('prob-distribution').classList.add('hidden');
    }
}

// ============================================================================
// DASHBOARD & STATS
// ============================================================================

async function loadDashboard() {
    try {
        const res = await authFetch(`${BACKEND_URL}/stats`);
        const data = await res.json();
        
        document.getElementById('stat-total').innerText = data.total;
        document.getElementById('stat-critical').innerText = data.critical;
        document.getElementById('stat-high').innerText = data.high;
        document.getElementById('stat-medium').innerText = data.medium;
        
        renderCharts(data);
    } catch (e) {
        if(e.message !== "Unauthorized") console.error("Failed to load stats", e);
    }
}

function renderCharts(data) {
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.font.family = 'Inter';
    
    // 1. Bar Chart
    const ctxBar = document.getElementById('threatChart').getContext('2d');
    if(threatChartInstance) threatChartInstance.destroy();
    
    const barLabels = data.attack_counts.map(x => x.type);
    const barData = data.attack_counts.map(x => x.count);
    
    // Gradient
    let gradient = ctxBar.createLinearGradient(0, 0, 0, 400);
    gradient.addColorStop(0, 'rgba(59, 130, 246, 0.8)');   
    gradient.addColorStop(1, 'rgba(139, 92, 246, 0.8)');

    threatChartInstance = new Chart(ctxBar, {
        type: 'bar',
        data: {
            labels: barLabels.length ? barLabels : ['No Data'],
            datasets: [{
                label: 'Detections',
                data: barData.length ? barData : [0],
                backgroundColor: gradient,
                borderRadius: 4,
                borderWidth: 0
            }]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { grid: { color: 'rgba(99, 179, 237, 0.1)' } },
                x: { grid: { display: false } }
            }
        }
    });

    // 2. Doughnut Chart (Severity)
    const ctxDoughnut = document.getElementById('severityChart').getContext('2d');
    if(severityChartInstance) severityChartInstance.destroy();
    
    const sevMap = {};
    data.severity_counts.forEach(s => { sevMap[s.severity] = s.count; });
    
    severityChartInstance = new Chart(ctxDoughnut, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [
                    sevMap['Critical'] || 0,
                    sevMap['High'] || 0,
                    sevMap['Medium'] || 0,
                    sevMap['Low'] || 0
                ],
                backgroundColor: ['#ef4444', '#f97316', '#eab308', '#22c55e'],
                borderWidth: 0,
                cutout: '70%'
            }]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });
}

// ============================================================================
// LIVE MONITOR FEED
// ============================================================================

async function fetchLiveFeed() {
    // Only poll if dashboard is active
    if (!document.getElementById('view-dashboard').classList.contains('active')) return;
    
    // Sometimes skip to simulate sporadic events
    if(Math.random() > 0.6) return;

    try {
        const res = await authFetch(`${BACKEND_URL}/live-feed`);
        const event = await res.json();
        
        const dot = document.getElementById('live-dot');
        dot.classList.add('active');
        setTimeout(() => dot.classList.remove('active'), 1000);
        
        addLiveEventUI(event);
        
        // Periodically refresh stats when live events come in
        if(Math.random() > 0.5) loadDashboard();
        
    } catch (e) {
        // silently fail on polling
    }
}

function addLiveEventUI(event) {
    const list = document.getElementById('live-feed-list');
    
    // remove placeholder if exists
    if(list.innerText.includes('Connecting')) {
        list.innerHTML = '';
    }
    
    const timeStr = new Date(event.timestamp).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit', second:'2-digit'});
    const sevClass = event.severity.toLowerCase();
    
    const div = document.createElement('div');
    div.className = `live-event severity-${sevClass}`;
    
    div.innerHTML = `
        <span class="event-time">${timeStr}</span>
        <span class="event-badge ${sevClass}">${event.severity}</span>
        <span class="event-type" style="color: var(--text-primary)">${event.predicted_type}</span>
        <span class="event-log">${event.log_entry}</span>
        <span style="font-size: 11px; color: var(--text-muted)">SRC: ${event.source_ip}</span>
    `;
    
    list.prepend(div);
    
    // Keep max 20 events
    while(list.children.length > 20) {
        list.removeChild(list.lastChild);
    }
}

// ============================================================================
// HISTORY VIEW
// ============================================================================

async function loadHistory() {
    try {
        const res = await authFetch(`${BACKEND_URL}/history`);
        const data = await res.json();
        
        const tbody = document.querySelector('#history-table tbody');
        tbody.innerHTML = '';
        
        if (data.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding: 30px;">No investigation history found.</td></tr>';
            return;
        }
        
        data.forEach(item => {
            const sevClass = item.severity.toLowerCase();
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td style="font-family: monospace">${new Date(item.timestamp).toLocaleString()}</td>
                <td style="max-width:300px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;" title="${item.user_input}">${item.user_input}</td>
                <td style="font-weight: 500">${item.attack_type}</td>
                <td><span class="confidence-pill">${Math.round(item.confidence)}%</span></td>
                <td>
                    <span class="severity-dot ${sevClass}"></span>
                    ${item.severity}
                </td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) {
        if(e.message !== "Unauthorized") console.error("Failed to load history", e);
    }
}
