import axios from 'axios';

// Small wrapper so every admin screen talks to the API the same way.
export function makeApi(API_BASE, token) {
  const headers = { Authorization: `Bearer ${token}` };
  return {
    get: (url, params) => axios.get(`${API_BASE}${url}`, { headers, params }).then((r) => r.data),
    post: (url, body) => axios.post(`${API_BASE}${url}`, body ?? {}, { headers }).then((r) => r.data),
    put: (url, body) => axios.put(`${API_BASE}${url}`, body ?? {}, { headers }).then((r) => r.data),
    patch: (url, body) => axios.patch(`${API_BASE}${url}`, body ?? {}, { headers }).then((r) => r.data),
    del: (url) => axios.delete(`${API_BASE}${url}`, { headers }).then((r) => r.data),
    blob: (url, params) => axios.get(`${API_BASE}${url}`, { headers, params, responseType: 'blob' }).then((r) => r.data),
  };
}

// The server answers with a string, a {message} object, or a list of validation problems.
export function errText(e, fallback = 'Something went wrong.') {
  const d = e?.response?.data?.detail;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && !Array.isArray(d) && d.message) return d.message;
  if (Array.isArray(d)) return d.map((x) => x.msg).join('; ');
  return fallback;
}

export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
