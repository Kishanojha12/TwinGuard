import axios from 'axios';

/**
 * TwinGuard API service.
 * Axios instance with JWT interceptor and base URL configuration.
 */

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:8000';

const api = axios.create({
  baseURL: `${API_BASE}/api`,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor — attach JWT token
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('twinguard_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Response interceptor — handle 401s
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('twinguard_token');
      localStorage.removeItem('twinguard_role');
      // Don't redirect if already on login page
      if (window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

// ---- API Methods ----

export const authApi = {
  login: (username, password) =>
    api.post('/auth/login', { username, password }),
};

export const networkApi = {
  getAll: () => api.get('/networks'),
  getDetail: (bssid) => api.get(`/networks/${encodeURIComponent(bssid)}`),
};

export const trustedApi = {
  getAll: () => api.get('/trusted'),
  add: (profile) => api.post('/trusted', profile),
  remove: (ssid) => api.delete(`/trusted/${encodeURIComponent(ssid)}`),
};

export const alertApi = {
  getAll: (params = {}) => api.get('/alerts', { params }),
  dismiss: (id) => api.post(`/alerts/${id}/dismiss`),
};

export const historyApi = {
  getAll: (params = {}) => api.get('/history', { params }),
};

export const statsApi = {
  get: () => api.get('/stats'),
};

export const exportApi = {
  download: (format, dataType = 'scans') =>
    api.get(`/export/${format}`, {
      params: { data_type: dataType },
      responseType: 'blob',
    }),
};

export const configApi = {
  update: (config) => api.post('/config', config),
};

export const tlsApi = {
  validate: (host, port = 443) =>
    api.get('/tls/validate', { params: { host, port } }),
};

export default api;
