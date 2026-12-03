import axios from 'axios'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000',
  timeout: 30_000,
})

export function setAccessToken(token: string | null) {
  if (token) {
    localStorage.setItem('secure-code-access-token', token)
    api.defaults.headers.common.Authorization = `Bearer ${token}`
  } else {
    localStorage.removeItem('secure-code-access-token')
    delete api.defaults.headers.common.Authorization
  }
}

const storedToken = localStorage.getItem('secure-code-access-token')
if (storedToken) setAccessToken(storedToken)

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) setAccessToken(null)
    return Promise.reject(error)
  },
)

export async function register(name: string, email: string, password: string) {
  const response = await api.post('/api/v1/auth/register', { name, email, password })
  return response.data
}

export async function login(email: string, password: string) {
  const response = await api.post('/api/v1/auth/login', { email, password })
  setAccessToken(response.data.access_token)
  return response.data
}

export async function me() {
  const response = await api.get('/api/v1/auth/me')
  return response.data
}

export async function startScan(language: string, code: string, file?: File) {
  const form = new FormData()
  form.set('language', language)
  form.set('code', code)
  if (file) form.set('file', file)
  const response = await api.post('/api/v1/scans', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return response.data
}

export async function getScan(scanId: string) {
  const response = await api.get(`/api/v1/scans/${encodeURIComponent(scanId)}`)
  return response.data
}

export async function getScanResults(scanId: string) {
  const response = await api.get(`/api/v1/scans/${encodeURIComponent(scanId)}/results`)
  return response.data
}

export async function getDashboard() {
  const response = await api.get('/api/v1/dashboard')
  return response.data
}

export async function getHistory() {
  const response = await api.get('/api/v1/history')
  return response.data
}

export async function deleteScan(scanId: string) {
  await api.delete(`/api/v1/scans/${encodeURIComponent(scanId)}`)
}
