// ========================================
// NextBGP RTBH — Dashboard Logic
// ========================================

// Store Chart.js instances outside Alpine's reactive proxy to prevent
// "Maximum call stack size exceeded" from deep proxy traversal
const _chartInstances = {
    threatChart: null,
    compositionChart: null
};

function dashboard() {
    return {
        appName: 'NextBGP RTBH',
        sidebarOpen: false,
        tab: 'dashboard',
        darkMode: true,
        stats: { route_count: 0, dynamic_routes_count: 0, peer_count: 0, connected_peers: 0 },
        config: { app_name: '', local_as: 0, router_id: '', dynamic_duration: 5, min_threat_score: 40 },
        routes: [],
        filteredRoutes: [],
        filterDynamic: false,
        peers: [],
        feeds: [],
        logs: [],
        whitelistText: '',

        // Search & Pagination
        searchQuery: '',
        currentPage: 1,
        itemsPerPage: 50,

        // Modals
        showManualBlackholeModal: false,
        manualBlackhole: { prefix: '' },
        showAddPeerModal: false,
        showEditPeerModal: false,
        showConfigModal: false,
        showPeerDetailModal: false,
        showAddFeedModal: false,
        showEditFeedModal: false,

        // Forms
        newPeer: { address: '', asn: '', tenant_name: '', route_types: ['dynamic'], subscriptions: [] },
        editingPeer: { old_address: '', address: '', asn: '', tenant_name: '', route_types: [], subscriptions: [] },
        selectedPeer: null,
        generatedConfig: '',
        newFeed: { name: '', description: '', prefixes_text: '', next_hop: '', community: '', active: true },
        editingFeed: { id: '', name: '', description: '', prefixes_text: '', next_hop: '', community: '', active: true },
        
        // Form Validation Errors
        addressError: '',
        asnError: '',
        editAddressError: '',
        editAsnError: '',

        // Notifications
        notifications: [],
        
        // Loading States
        isLoading: {
            peers: false,
            routes: false,
            status: false,
            config: false,
            addPeer: false,
            updatePeer: false,
            deletePeer: false
        },

        // Charts (instances stored in _chartInstances to avoid Alpine proxy)
        chartHistory: [], // { time: 'HH:MM:SS', total: 0, dynamic: 0 }
        
        // Fetch State Management
        isFetching: false,
        lastErrorNotification: 0,
        refreshInterval: null,
        lastChartUpdate: 0,

        chartsInitialized: false,

        init() {
            this.fetchData();

            // Clear any existing intervals to prevent duplicates
            if (this.refreshInterval) {
                clearInterval(this.refreshInterval);
            }

            // Poll every 5s
            this.refreshInterval = setInterval(() => {
                this.fetchData();
            }, 5000);
        },

        // Cleanup method
        destroy() {
            if (this.refreshInterval) {
                clearInterval(this.refreshInterval);
                this.refreshInterval = null;
            }
            if (_chartInstances.threatChart) {
                _chartInstances.threatChart.destroy();
                _chartInstances.threatChart = null;
            }
            if (_chartInstances.compositionChart) {
                _chartInstances.compositionChart.destroy();
                _chartInstances.compositionChart = null;
            }
            this.chartsInitialized = false;
        },

        toggleTheme() {
            this.darkMode = !this.darkMode;
            if (this.darkMode) {
                document.documentElement.classList.add('dark');
            } else {
                document.documentElement.classList.remove('dark');
            }
        },

        initCharts() {
            // Guard: only init once, and only when canvas is visible
            if (this.chartsInitialized) return;
            
            const threatEl = document.getElementById('threatChart');
            const compEl = document.getElementById('compositionChart');
            if (!threatEl || !compEl) return;
            
            // Check canvas is visible (not inside display:none)
            if (threatEl.offsetParent === null) return;
            
            try {
            // Threat History Chart
            const ctxThreat = threatEl.getContext('2d');
            _chartInstances.threatChart = new Chart(ctxThreat, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [
                        {
                            label: 'Total Blackholes',
                            data: [],
                            borderColor: '#ef4444',
                            backgroundColor: 'rgba(239, 68, 68, 0.1)',
                            tension: 0.4,
                            fill: true,
                            borderWidth: 2
                        },
                        {
                            label: 'Dynamic Threats',
                            data: [],
                            borderColor: '#f59e0b',
                            backgroundColor: 'rgba(245, 158, 11, 0.05)',
                            borderDash: [5, 5],
                            tension: 0.4,
                            fill: true,
                            borderWidth: 2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: false,
                    plugins: {
                        legend: { labels: { color: '#9ca3af' } },
                        tooltip: { mode: 'index', intersect: false }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            grid: { color: 'rgba(75, 85, 99, 0.2)' },
                            ticks: { color: '#9ca3af' }
                        },
                        x: {
                            grid: { display: false },
                            ticks: { color: '#9ca3af', maxTicksLimit: 8 }
                        }
                    },
                    interaction: {
                        mode: 'nearest',
                        axis: 'x',
                        intersect: false
                    }
                }
            });

            // Composition Chart
            const ctxComp = compEl.getContext('2d');
            _chartInstances.compositionChart = new Chart(ctxComp, {
                type: 'doughnut',
                data: {
                    labels: ['Static List', 'Dynamic Threats'],
                    datasets: [{
                        data: [0, 0],
                        backgroundColor: ['#3b82f6', '#f59e0b'],
                        borderWidth: 0,
                        hoverOffset: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#9ca3af', padding: 20 } }
                    },
                    cutout: '75%'
                }
            });
            
            this.chartsInitialized = true;
            } catch (e) {
                console.warn('Chart init deferred:', e.message);
            }
        },

        updateCharts() {
            // Only update charts when dashboard tab is active
            if (this.tab !== 'dashboard') return;
            
            // Lazy init: create charts on first update when canvas is visible
            if (!this.chartsInitialized) {
                this.initCharts();
                if (!this.chartsInitialized) return;
            }
            
            try {
                const timeStr = new Date().toLocaleTimeString();
                const total = this.stats.route_count || 0;
                const dynamic = this.stats.dynamic_routes_count || 0;
                const staticCount = Math.max(0, total - dynamic);

                // Update History Line Chart
                if (_chartInstances.threatChart) {
                    _chartInstances.threatChart.data.labels.push(timeStr);
                    _chartInstances.threatChart.data.datasets[0].data.push(total);
                    _chartInstances.threatChart.data.datasets[1].data.push(dynamic);

                    // Keep last 20 points
                    if (_chartInstances.threatChart.data.labels.length > 20) {
                        _chartInstances.threatChart.data.labels.shift();
                        _chartInstances.threatChart.data.datasets[0].data.shift();
                        _chartInstances.threatChart.data.datasets[1].data.shift();
                    }
                    _chartInstances.threatChart.update('none');
                }

                // Update Doughnut Chart
                if (_chartInstances.compositionChart) {
                    _chartInstances.compositionChart.data.datasets[0].data = [staticCount, dynamic];
                    _chartInstances.compositionChart.update('none');
                }
            } catch (e) {
                console.warn('Chart update error:', e.message);
            }
        },

        async fetchData() {
            // Prevent concurrent fetches
            if (this.isFetching || document.hidden) return;
            
            this.isFetching = true;
            try {
                // Parallel fetch with individual error handling
                const fetchPromises = [
                    this.fetchStatus().catch(err => {
                        console.error('Status fetch failed:', err);
                        // Only show notification if not in rapid succession
                        if (!this.lastErrorNotification || Date.now() - this.lastErrorNotification > 5000) {
                            this.showNotification('Error', 'Failed to fetch status data', 'error');
                            this.lastErrorNotification = Date.now();
                        }
                        return null;
                    }),
                    this.fetchLogs().catch(err => {
                        console.error('Logs fetch failed:', err);
                        return [];
                    }),
                    this.fetchRoutes().catch(err => {
                        console.error('Routes fetch failed:', err);
                        if (!this.lastErrorNotification || Date.now() - this.lastErrorNotification > 5000) {
                            this.showNotification('Error', 'Failed to fetch routes data', 'error');
                            this.lastErrorNotification = Date.now();
                        }
                        return { routes: [] };
                    }),
                    this.fetchPeers().catch(err => {
                        console.error('Peers fetch failed:', err);
                        if (!this.lastErrorNotification || Date.now() - this.lastErrorNotification > 5000) {
                            this.showNotification('Error', 'Failed to fetch peers data', 'error');
                            this.lastErrorNotification = Date.now();
                        }
                        return [];
                    })
                ];

                // Add config fetch only when on settings tab
                if (this.tab === 'settings') {
                    fetchPromises.push(
                        this.fetchConfig().catch(err => {
                            console.error('Config fetch failed:', err);
                            if (!this.lastErrorNotification || Date.now() - this.lastErrorNotification > 5000) {
                                this.showNotification('Error', 'Failed to fetch configuration', 'error');
                                this.lastErrorNotification = Date.now();
                            }
                            return {};
                        })
                    );
                }

                // Fetch feeds when on feeds tab
                if (this.tab === 'feeds') {
                    fetchPromises.push(
                        this.fetchFeeds().catch(err => {
                            console.error('Feeds fetch failed:', err);
                            return [];
                        })
                    );
                }

                await Promise.all(fetchPromises);
                this.updateCharts();

            } catch (e) {
                console.error('Fetch cycle error:', e);
                // Rate limit error notifications
                if (!this.lastErrorNotification || Date.now() - this.lastErrorNotification > 5000) {
                    this.showNotification('Error', 'Data refresh failed: ' + e.message, 'error');
                    this.lastErrorNotification = Date.now();
                }
            } finally {
                this.isFetching = false;
            }
        },

        // --- API Calls ---
        async fetchStatus() {
            try {
                const res = await fetch('/api/status');
                if (!res.ok) {
                    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
                }
                const data = await res.json();
                this.stats = { ...this.stats, ...data };
            } catch (error) {
                console.error('fetchStatus error:', error);
                throw error;
            }
        },

        async fetchLogs() {
            try {
                const res = await fetch('/api/logs');
                if (!res.ok) {
                    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
                }
                const data = await res.json();
                this.logs = data || [];
            } catch (error) {
                console.error('fetchLogs error:', error);
                throw error;
            }
        },

        async fetchRoutes() {
            try {
                const res = await fetch('/api/routes');
                if (!res.ok) {
                    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
                }
                const data = await res.json();
                this.routes = data.routes || [];
                // Update stats locally just in case
                this.stats.route_count = this.routes.length;
                this.applyFilter();
            } catch (error) {
                console.error('fetchRoutes error:', error);
                throw error;
            }
        },

        async fetchPeers() {
            try {
                const res = await fetch('/api/peers');
                if (!res.ok) {
                    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
                }
                const data = await res.json();
                this.peers = data || [];
            } catch (error) {
                console.error('fetchPeers error:', error);
                throw error;
            }
        },

        async fetchConfig() {
            try {
                const res = await fetch('/api/config');
                if (!res.ok) {
                    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
                }
                const data = await res.json();
                this.config = { ...this.config, ...data };
                if (data.app_name) {
                    this.appName = data.app_name;
                }
                if (data.whitelist) {
                    this.whitelistText = data.whitelist.join('\n');
                } else {
                    this.whitelistText = '';
                }
            } catch (error) {
                console.error('fetchConfig error:', error);
                throw error;
            }
        },

        // --- Actions ---
        async addManualBlackhole() {
            if (!this.manualBlackhole.prefix) return;
            try {
                const res = await fetch('/api/routes', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.manualBlackhole)
                });
                if (res.ok) {
                    this.showManualBlackholeModal = false;
                    this.manualBlackhole.prefix = '';
                    this.fetchData();
                    this.showNotification('Success', 'IP Blackholed successfully', 'success');
                } else {
                    this.showNotification('Error', await res.text(), 'error');
                }
            } catch (e) { this.showNotification('Error', e.message, 'error'); }
        },

        async saveConfig() {
            if (!confirm('Saving configuration will RESTART the service. Continue?')) return;
            
            // Parse whitelist text to array
            if (this.whitelistText) {
                this.config.whitelist = this.whitelistText.split('\n')
                    .map(ip => ip.trim())
                    .filter(ip => ip.length > 0);
            } else {
                this.config.whitelist = [];
            }
            
            try {
                const res = await fetch('/api/config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.config)
                });
                if (res.ok) {
                    alert('Configuration saved. Service is restarting...');
                    setTimeout(() => window.location.reload(), 3000);
                } else {
                    alert('Failed: ' + await res.text());
                }
            } catch (e) { alert('Error: ' + e.message); }
        },

        // Peer Actions
        async addPeer() {
            // Validate inputs
            if (!this.newPeer.address || !this.newPeer.asn) {
                this.showNotification('Validation Error', 'Both IP address and ASN are required', 'error');
                return;
            }
            
            // Validate IP address format
            if (!this.isValidIP(this.newPeer.address)) {
                this.showNotification('Validation Error', 'Invalid IP address format', 'error');
                return;
            }
            
            // Validate ASN range
            if (this.newPeer.asn < 1 || this.newPeer.asn > 4294967295) {
                this.showNotification('Validation Error', 'ASN must be between 1 and 4294967295', 'error');
                return;
            }

            try {
                const res = await fetch('/api/peers', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.newPeer)
                });
                
                if (res.ok) {
                    this.generateMikrotikConfig(this.newPeer.address, this.newPeer.asn);
                    this.showAddPeerModal = false;
                    this.showConfigModal = true;
                    this.newPeer = { address: '', asn: '', tenant_name: '', route_types: ['dynamic'], subscriptions: [] };
                    await this.fetchPeers();
                    this.showNotification('Success', 'Peer added successfully', 'success');
                } else {
                    const errorMsg = await res.text();
                    this.showNotification('Error', errorMsg || 'Failed to add peer', 'error');
                }
            } catch (e) {
                console.error('addPeer error:', e);
                this.showNotification('Error', 'Network error: ' + e.message, 'error');
            }
        },

        async deletePeer(address) {
            if (!confirm('Remove peer ' + address + '?')) return;
            
            try {
                const res = await fetch('/api/peers?address=' + encodeURIComponent(address), { 
                    method: 'DELETE' 
                });
                
                if (res.ok) {
                    await this.fetchPeers();
                    this.showNotification('Success', 'Peer removed successfully', 'success');
                } else {
                    const errorMsg = await res.text();
                    this.showNotification('Error', errorMsg || 'Failed to delete peer', 'error');
                }
            } catch (e) {
                console.error('deletePeer error:', e);
                this.showNotification('Error', 'Network error: ' + e.message, 'error');
            }
        },

        async updatePeer() {
            // Validate inputs
            if (!this.editingPeer.address || !this.editingPeer.asn) {
                this.showNotification('Validation Error', 'Both IP address and ASN are required', 'error');
                return;
            }
            
            if (!this.isValidIP(this.editingPeer.address)) {
                this.showNotification('Validation Error', 'Invalid IP address format', 'error');
                return;
            }
            
            if (this.editingPeer.asn < 1 || this.editingPeer.asn > 4294967295) {
                this.showNotification('Validation Error', 'ASN must be between 1 and 4294967295', 'error');
                return;
            }

            try {
                const res = await fetch('/api/peers', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.editingPeer)
                });
                
                if (res.ok) {
                    this.showEditPeerModal = false;
                    await this.fetchPeers();
                    this.showNotification('Success', 'Peer updated successfully', 'success');
                } else {
                    const errorMsg = await res.text();
                    this.showNotification('Error', errorMsg || 'Failed to update peer', 'error');
                }
            } catch (e) {
                console.error('updatePeer error:', e);
                this.showNotification('Error', 'Network error: ' + e.message, 'error');
            }
        },

        // --- Helpers ---
        // Validation Functions
        isValidIP(ip) {
            const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
            if (!ipv4Regex.test(ip)) return false;
            
            const octets = ip.split('.');
            return octets.every(octet => {
                const num = parseInt(octet, 10);
                return num >= 0 && num <= 255;
            });
        },

        isValidASN(asn) {
            return Number.isInteger(asn) && asn >= 1 && asn <= 4294967295;
        },

        validateIPAddress(ip, errorField) {
            if (!ip) {
                this[errorField] = 'IP address is required';
                return false;
            }
            
            if (!this.isValidIP(ip)) {
                this[errorField] = 'Invalid IP address format';
                return false;
            }
            
            this[errorField] = '';
            return true;
        },

        validateASN(asn, errorField) {
            if (asn === undefined || asn === null || asn === '') {
                this[errorField] = 'ASN is required';
                return false;
            }
            
            if (!this.isValidASN(asn)) {
                this[errorField] = 'ASN must be between 1 and 4294967295';
                return false;
            }
            
            this[errorField] = '';
            return true;
        },

        clearValidationErrors() {
            this.addressError = '';
            this.asnError = '';
            this.editAddressError = '';
            this.editAsnError = '';
        },

        // Enhanced form submission with validation
        async addPeerWithValidation() {
            // Clear previous errors
            this.clearValidationErrors();
            
            // Validate all fields
            const isAddressValid = this.validateIPAddress(this.newPeer.address, 'addressError');
            const isAsnValid = this.validateASN(this.newPeer.asn, 'asnError');
            
            if (!isAddressValid || !isAsnValid) {
                this.showError('Please fix the validation errors before submitting');
                return;
            }
            
            // Proceed with peer addition
            await this.addPeer();
        },

        applyFilter() {
            this.filteredRoutes = this.filterDynamic
                ? this.routes.filter(r => r.source === 'dynamic')
                : this.routes;
        },

        toggleDynamicFilter() {
            this.filterDynamic = !this.filterDynamic;
            this.applyFilter();
        },

        get paginatedRoutes() {
            let routes = this.filteredRoutes;
            if (this.searchQuery) {
                const lower = this.searchQuery.toLowerCase();
                routes = routes.filter(r => r.prefix.toLowerCase().includes(lower));
            }
            const start = (this.currentPage - 1) * this.itemsPerPage;
            return routes.slice(start, start + this.itemsPerPage);
        },

        get totalPages() {
            const count = this.searchQuery
                ? this.filteredRoutes.filter(r => r.prefix.toLowerCase().includes(this.searchQuery.toLowerCase())).length
                : this.filteredRoutes.length;
            return Math.ceil(count / this.itemsPerPage);
        },

        formatTime(iso) { return iso ? new Date(iso).toLocaleTimeString() : '-'; },

        getTimeRemaining(iso) {
            if (!iso) return '';
            const min = Math.round((new Date(iso) - new Date()) / 60000);
            return min <= 0 ? 'Expiring...' : min + 'm left';
        },

        peerStateLabel(peer) {
            if (peer.connected) return 'Established';
            return peer.session_state ? peer.session_state.replace('SESSION_STATE_', '') : 'Idle';
        },

        generateMikrotikConfig(ip, asn) {
            const serverAs = this.config.local_as || this.stats.local_as || 65001;
            const serverIp = this.config.router_id || this.stats.router_id || 'SERVER_IP';
            this.generatedConfig = `/routing bgp connection add name="GoBGP-RTBH" remote.address=${serverIp} .as=${serverAs} local.role=ebgp as=${asn} router-id=${ip} input.filter=RTBH-IN connect=yes listen=yes`;
        },

        copyConfig() {
            navigator.clipboard.writeText(this.generatedConfig);
            this.showNotification('Copied', 'Config copied to clipboard', 'success');
        },

        showNotification(title, msg, type = 'info', duration = 4000) {
            // Prevent duplicate notifications
            const existing = this.notifications.find(n => n.title === title && n.msg === msg);
            if (existing) return;
            
            const id = Date.now() + Math.random();
            this.notifications.push({ 
                id, 
                title, 
                msg, 
                type,
                timestamp: new Date()
            });
            
            // Auto-remove after duration
            setTimeout(() => {
                this.notifications = this.notifications.filter(n => n.id !== id);
            }, duration);
        },

        // Enhanced notification methods
        showError(msg) {
            this.showNotification('Error', msg, 'error');
        },

        showSuccess(msg) {
            this.showNotification('Success', msg, 'success');
        },

        showWarning(msg) {
            this.showNotification('Warning', msg, 'warning');
        },

        showInfo(msg) {
            this.showNotification('Info', msg, 'info');
        },

        openPeerDetail(peer) {
            this.selectedPeer = JSON.parse(JSON.stringify(peer));
            this.showPeerDetailModal = true;
        },

        openEditPeer(peer) {
            this.editingPeer = {
                old_address: peer.address,
                address: peer.address,
                asn: peer.asn,
                tenant_name: peer.tenant_name || '',
                route_types: peer.route_types ? [...peer.route_types] : ['all'],
                subscriptions: peer.subscriptions ? [...peer.subscriptions] : []
            };
            this.showEditPeerModal = true;
        },

        // --- Feed Methods ---
        async fetchFeeds() {
            try {
                const res = await fetch('/api/feeds');
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const data = await res.json();
                this.feeds = data || [];
            } catch (error) {
                console.error('fetchFeeds error:', error);
                throw error;
            }
        },

        parsePrefixes(text) {
            return text.split('\n').map(l => l.trim()).filter(l => l.length > 0);
        },

        async createFeed() {
            const prefixes = this.parsePrefixes(this.newFeed.prefixes_text);
            if (!this.newFeed.name || prefixes.length === 0) {
                this.showNotification('Validation Error', 'Feed name and at least one prefix are required', 'error');
                return;
            }
            try {
                const res = await fetch('/api/feeds', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        name: this.newFeed.name,
                        description: this.newFeed.description,
                        prefixes: prefixes,
                        next_hop: this.newFeed.next_hop,
                        community: this.newFeed.community,
                        active: this.newFeed.active
                    })
                });
                if (res.ok) {
                    this.showAddFeedModal = false;
                    this.newFeed = { name: '', description: '', prefixes_text: '', next_hop: '', community: '', active: true };
                    await this.fetchFeeds();
                    this.showNotification('Success', 'Feed created successfully', 'success');
                } else {
                    this.showNotification('Error', await res.text(), 'error');
                }
            } catch (e) {
                this.showNotification('Error', e.message, 'error');
            }
        },

        openEditFeed(feed) {
            this.editingFeed = {
                id: feed.id,
                name: feed.name,
                description: feed.description || '',
                prefixes_text: (feed.prefixes || []).join('\n'),
                next_hop: feed.next_hop || '',
                community: feed.community || '',
                active: feed.active
            };
            this.showEditFeedModal = true;
        },

        async updateFeed() {
            const prefixes = this.parsePrefixes(this.editingFeed.prefixes_text);
            if (!this.editingFeed.name || prefixes.length === 0) {
                this.showNotification('Validation Error', 'Feed name and at least one prefix are required', 'error');
                return;
            }
            try {
                const res = await fetch('/api/feeds?id=' + encodeURIComponent(this.editingFeed.id), {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        name: this.editingFeed.name,
                        description: this.editingFeed.description,
                        prefixes: prefixes,
                        next_hop: this.editingFeed.next_hop,
                        community: this.editingFeed.community,
                        active: this.editingFeed.active
                    })
                });
                if (res.ok) {
                    this.showEditFeedModal = false;
                    await this.fetchFeeds();
                    this.showNotification('Success', 'Feed updated successfully', 'success');
                } else {
                    this.showNotification('Error', await res.text(), 'error');
                }
            } catch (e) {
                this.showNotification('Error', e.message, 'error');
            }
        },

        async deleteFeed(feed) {
            if (!confirm('Delete feed "' + feed.name + '"? All routes will be withdrawn.')) return;
            try {
                const res = await fetch('/api/feeds?id=' + encodeURIComponent(feed.id), { method: 'DELETE' });
                if (res.ok) {
                    await this.fetchFeeds();
                    this.showNotification('Success', 'Feed deleted', 'success');
                } else {
                    this.showNotification('Error', await res.text(), 'error');
                }
            } catch (e) {
                this.showNotification('Error', e.message, 'error');
            }
        }
    }
}
