import axios from 'axios'

const apiBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim()
if (!import.meta.env.DEV && !apiBaseUrl) {
  throw new Error('VITE_API_BASE_URL must be configured for production.')
}

export const api = axios.create({
  baseURL: import.meta.env.DEV ? '/' : apiBaseUrl,
  timeout: 65_000,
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
    if (error.response?.status === 401) {
      setAccessToken(null)
      window.dispatchEvent(new Event('auth:expired'))
    }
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

export async function updateProfile(name: string) {
  const response = await api.patch('/api/v1/auth/me', { name })
  return response.data
}

export async function requestPasswordReset(email: string) {
  const response = await api.post('/api/v1/auth/password-reset/request', { email })
  return response.data
}

export async function confirmPasswordReset(token: string, newPassword: string) {
  const response = await api.post('/api/v1/auth/password-reset/confirm', {
    token,
    new_password: newPassword,
  })
  return response.data
}

export async function changePassword(currentPassword: string, newPassword: string) {
  const response = await api.post('/api/v1/auth/change-password', {
    current_password: currentPassword,
    new_password: newPassword,
  })
  return response.data
}

export async function deleteAccount(password: string) {
  await api.delete('/api/v1/auth/me', { data: { password } })
}

export async function startScan(language: string, code: string, files: File[] = []) {
  const form = new FormData()
  form.set('language', language)
  form.set('code', code)
  files.forEach((file) => form.append('files', file))
  const response = await api.post('/api/v1/scans', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return response.data
}

export async function startGitHubScan(
  repoUrl: string,
  branch: string,
  language: string,
  authorizationConfirmed: boolean,
) {
  const response = await api.post('/api/v1/scans/github', {
    repo_url: repoUrl,
    branch,
    language: language.toLowerCase(),
    authorization_confirmed: authorizationConfirmed,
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

export async function getVulnerability(vulnerabilityId: string) {
  const response = await api.get(`/api/v1/vulnerabilities/${encodeURIComponent(vulnerabilityId)}`)
  return response.data
}

export async function updateVulnerabilityStatus(vulnerabilityId: string, status: string) {
  const response = await api.patch(
    `/api/v1/vulnerabilities/${encodeURIComponent(vulnerabilityId)}`,
    { status },
  )
  return response.data
}

export async function getReportPreview(scanId: string) {
  const response = await api.get(`/api/v1/reports/${encodeURIComponent(scanId)}`)
  return response.data
}

export async function downloadReport(scanId: string) {
  const response = await api.get(
    `/api/v1/reports/${encodeURIComponent(scanId)}/download`,
    { responseType: 'blob' },
  )
  return response.data as Blob
}

export async function getAllVulnerabilities() {
  const response = await api.get('/api/v1/vulnerabilities')
  return response.data
}

export async function getAIStatus() {
  const response = await api.get('/api/v1/ai/status')
  return response.data
}

export async function explainFindingAI(vulnerabilityId: string) {
  const response = await api.post(
    `/api/v1/ai/findings/${encodeURIComponent(vulnerabilityId)}/explain`,
  )
  return response.data
}

export async function reviewCodeAI(scanId: string, language: string, source: string) {
  const response = await api.post(
    `/api/v1/ai/scans/${encodeURIComponent(scanId)}/review`,
    { language: language.toLowerCase(), source },
  )
  return response.data
}

export async function analyzeCodeAI(language: string, source: string) {
  const response = await api.post('/api/v1/ai/analyze', {
    language: language.toLowerCase(),
    source,
  })
  return response.data
}

export async function summarizeScanAI(scanId: string) {
  const response = await api.post(
    `/api/v1/ai/scans/${encodeURIComponent(scanId)}/summary`,
  )
  return response.data
}

export async function deleteScan(scanId: string) {
  await api.delete(`/api/v1/scans/${encodeURIComponent(scanId)}`)
}
