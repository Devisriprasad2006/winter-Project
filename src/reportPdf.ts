import { getCounts, type Finding, type ScanRecord, severities } from './appData'

function pdfText(value: string) {
  return value
    .replace(/[^\x20-\x7E]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .slice(0, 105)
}

export function downloadScanReport(scan: ScanRecord, findings: Finding[]) {
  const counts = getCounts(findings)
  const lines = [
    'SECURE CODE ANALYZER - DEMO SCAN REPORT',
    `Scan: ${scan.id} | ${scan.name} | ${scan.lang}`,
    `Date: ${new Date(scan.date).toLocaleString()}`,
    `Security score: ${scan.score}/100`,
    `Total findings: ${findings.length}`,
    ...severities.map((severity) => `${severity}: ${counts[severity]}`),
    '',
    'FINDINGS',
    ...findings.map((finding) =>
      `${finding.severity} | ${finding.type} | ${finding.file}:${finding.line} | ${finding.cwe}`,
    ),
    '',
    'Demo report: findings are simulated examples and are not the result of a real security analysis.',
  ]
  const pages = Array.from({ length: Math.ceil(lines.length / 45) }, (_, index) =>
    lines.slice(index * 45, (index + 1) * 45),
  )
  const objects: string[] = []
  const pageRefs = pages.map((_, index) => `${4 + index * 2} 0 R`).join(' ')
  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>'
  objects[2] = `<< /Type /Pages /Kids [${pageRefs}] /Count ${pages.length} >>`
  objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'

  pages.forEach((pageLines, index) => {
    const pageObject = 4 + index * 2
    const streamObject = pageObject + 1
    const text = [
      'BT',
      '/F1 10 Tf',
      '48 790 Td',
      '14 TL',
      ...pageLines.map((line) => `(${pdfText(line)}) Tj T*`),
      'ET',
    ].join('\n')
    objects[pageObject] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ${streamObject} 0 R >>`
    objects[streamObject] = `<< /Length ${text.length} >>\nstream\n${text}\nendstream`
  })

  let pdfDocument = '%PDF-1.4\n'
  const offsets = [0]
  for (let index = 1; index < objects.length; index += 1) {
    offsets[index] = pdfDocument.length
    pdfDocument += `${index} 0 obj\n${objects[index]}\nendobj\n`
  }
  const xrefOffset = pdfDocument.length
  pdfDocument += `xref\n0 ${objects.length}\n0000000000 65535 f \n`
  for (let index = 1; index < objects.length; index += 1) {
    pdfDocument += `${String(offsets[index]).padStart(10, '0')} 00000 n \n`
  }
  pdfDocument += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`

  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob([pdfDocument], { type: 'application/pdf' }))
  link.href = url
  link.download = `security-report-${scan.id}.pdf`
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
