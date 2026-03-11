        function dashboard() {
            return {
                sidebarOpen: false,
                tab: 'dashboard',
                darkMode: true,
                stats: { route_count: 0, dynamic_routes_count: 0, peer_count: 0, connected_peers: 0 },
                config: { local_as: 0, router_id: '', dynamic_duration: 5, min_threat_score: 40 },
                routes: [],
                filteredRoutes: [],
                filterDynamic: false,
                peers: [],
                logs: [],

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

                // Forms
                newPeer: { address: '', asn: '', tenant_name: '', route_types: ['dynamic'] },
                editingPeer: { old_address: '', address: '', asn: '', tenant_name: '', route_types: [] },
                selectedPeer: null,
                generatedConfig: '',
                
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

                // Charts
                threatChart: null,
                compositionChart: null,
                chartHistory: [], // { time: 'HH:MM:SS', total: 0, dynamic: 0 }
                
                // Fetch State Management
                isFetching: false,
                lastErrorNotification: 0,
                refreshInterval: null,
                lastChartUpdate: 0,

                init() {
                    this.fetchData();
                    this.initCharts();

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
                    // Threat History Chart
                    const ctxThreat = document.getElementById('threatChart').getContext('2d');
                    this.threatChart = new Chart(ctxThreat, {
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
                    const ctxComp = document.getElementById('compositionChart').getContext('2d');
                    this.compositionChart = new Chart(ctxComp, {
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
                            plugins: {
                                legend: { position: 'bottom', labels: { color: '#9ca3af', padding: 20 } }
                            },
                            cutout: '75%'
                        }
                    });
                },

                updateCharts() {
                    // Rate limit chart updates to prevent excessive rendering
                    const now = Date.now();
                    if (this.lastChartUpdate && now - this.lastChartUpdate < 100) {
                        return; // Skip if updated within last 100ms
                    }
                    this.lastChartUpdate = now;
                    
                    const timeStr = new Date().toLocaleTimeString();
                    const total = this.stats.route_count || 0;
                    const dynamic = this.stats.dynamic_routes_count || 0;
                    const staticCount = Math.max(0, total - dynamic);

                    // Update History Line Chart
                    if (this.threatChart) {
                        this.threatChart.data.labels.push(timeStr);
                        this.threatChart.data.datasets[0].data.push(total);
                        this.threatChart.data.datasets[1].data.push(dynamic);

                        // Keep last 20 points
                        if (this.threatChart.data.labels.length > 20) {
                            this.threatChart.data.labels.shift();
                            this.threatChart.data.datasets[0].data.shift();
                            this.threatChart.data.datasets[1].data.shift();
                        }
                        this.threatChart.update('none'); // efficient update
                    }

                    // Update Doughnut Chart
                    if (this.compositionChart) {
                        this.compositionChart.data.datasets[0].data = [staticCount, dynamic];
                        this.compositionChart.update();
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
                            this.newPeer = { address: '', asn: '', tenant_name: '', route_types: ['dynamic'] };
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
                        route_types: peer.route_types ? [...peer.route_types] : ['all']
                    };
                    this.showEditPeerModal = true;
                }
            }
        }
    </script>
