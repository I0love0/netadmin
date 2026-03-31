import axios from 'axios';

const api = axios.create({ baseURL: '/api' });

// Hosts
export const getHosts        = ()           => api.get('/hosts/').then(r => r.data);
export const getHost         = (id)         => api.get(`/hosts/${id}`).then(r => r.data);
export const updateHost      = (id, data)   => api.put(`/hosts/${id}`, data).then(r => r.data);
export const deleteHost      = (id)         => api.delete(`/hosts/${id}`).then(r => r.data);
export const getHostHistory  = (id)         => api.get(`/hosts/${id}/history`).then(r => r.data);
export const wakeOnLan       = (id)         => api.post(`/hosts/${id}/wol`).then(r => r.data);

// Subnets
export const getSubnets      = ()           => api.get('/subnets/').then(r => r.data);
export const createSubnet    = (data)       => api.post('/subnets/', data).then(r => r.data);
export const deleteSubnet    = (id)         => api.delete(`/subnets/${id}`).then(r => r.data);
export const updateSubnet    = (id, data)   => api.put(`/subnets/${id}`, data).then(r => r.data);

// Scan
export const discoverSubnet  = (data)       => api.post('/scan/discover', data).then(r => r.data);
export const portScan        = (data)       => api.post('/scan/portscan', data).then(r => r.data);
export const pingHost        = (ip)         => api.get(`/scan/status/${ip}`).then(r => r.data);
export const masscanSweep    = (data)       => api.post('/scan/masscan', data).then(r => r.data);

// SSH credentials
export const getSSHCreds     = (hostId)     => api.get(`/ssh/creds/${hostId}`).then(r => r.data);
export const addSSHCred      = (hostId, d)  => api.post(`/ssh/creds/${hostId}`, d).then(r => r.data);
export const deleteSSHCred   = (credId)     => api.delete(`/ssh/creds/${credId}`).then(r => r.data);

// Certificates
export const getUsers        = ()           => api.get('/certs/users').then(r => r.data);
export const generateCert    = (data)       => api.post('/certs/generate', data, { responseType: 'blob' }).then(r => r);
export const revokeCert      = (username)   => api.post(`/certs/revoke/${username}`).then(r => r.data);
export const downloadCert    = (username)   => `/api/certs/download/${username}`;
export const downloadCA      = ()           => '/api/certs/ca';

// Traffic
export const getInterfaces   = ()           => api.get('/traffic/interfaces').then(r => r.data);
export const captureTraffic  = (data)       => api.post('/traffic/capture', data).then(r => r.data);
export const analyzePcap     = (form)       => api.post('/traffic/analyze-pcap', form, { headers: { 'Content-Type': 'multipart/form-data' }}).then(r => r.data);
export const scanServices    = (ip)         => api.get(`/traffic/services/${ip}`).then(r => r.data);

// Network overview
export const getNetworkOverview = ()        => api.get('/network/overview').then(r => r.data);
export const getNetworkHeatmap  = ()        => api.get('/network/heatmap').then(r => r.data);
export const lookupCve          = (cveId)   => api.get(`/network/cve/${cveId}`).then(r => r.data);
export const getCertExpiry      = ()        => api.get('/network/certs').then(r => r.data);

// OSINT & Recon tools
export const osintWhois       = (target)    => api.get(`/osint/whois/${encodeURIComponent(target)}`).then(r => r.data);
export const osintCrtsh       = (domain)    => api.post('/osint/crtsh',       { domain }).then(r => r.data);
export const osintDnsrecon    = (domain)    => api.post('/osint/dnsrecon',    { domain }).then(r => r.data);
export const osintWhatWeb     = (target)    => api.post('/osint/whatweb',     { target }).then(r => r.data);
export const osintWafw00f     = (target)    => api.post('/osint/wafw00f',     { target }).then(r => r.data);
export const osintNikto       = (target)    => api.post('/osint/nikto',       { target }).then(r => r.data);
export const osintTestssl     = (target)    => api.post('/osint/testssl',     { target }).then(r => r.data);
export const osintArpScan     = (domain)    => api.post('/osint/arp-scan',    { domain }).then(r => r.data);
export const osintFeroxbuster = (data)      => api.post('/osint/feroxbuster', data).then(r => r.data);
export const osintHydra       = (data)      => api.post('/osint/hydra',       data).then(r => r.data);

export const osintMtr         = (target)  => api.get(`/osint/mtr/${encodeURIComponent(target)}`).then(r => r.data);
export const osintSnmpWalk    = (data)    => api.post('/osint/snmp-walk',    data).then(r => r.data);
export const osintHttpHeaders = (target)  => api.get(`/osint/http-headers/${encodeURIComponent(target)}`).then(r => r.data);
export const osintPortTest    = (data)    => api.post('/osint/port-test',    data).then(r => r.data);


// Users & RBAC (v3.0)
export const getMe          = ()         => api.get('/users/me').then(r => r.data);
export const listUsers      = ()         => api.get('/users/').then(r => r.data);
export const createUser     = (data)     => api.post('/users/', data).then(r => r.data);
export const updateUser     = (id, data) => api.put(`/users/${id}`, data).then(r => r.data);
export const deleteUser     = (id)       => api.delete(`/users/${id}`).then(r => r.data);

// Audit Log (v3.0)
export const getAuditLog    = (params)   => api.get('/audit/', { params }).then(r => r.data);

export default api;
