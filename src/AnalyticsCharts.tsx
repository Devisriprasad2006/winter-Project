import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'

interface DistributionItem {
  name: string
  value: number
  color: string
}

interface ActivityItem {
  month: string
  scans: number
  score: number
}

interface TrendItem {
  date: string
  score: number
  findings: number
}

interface BarItem {
  file: string
  value: number
}

const tooltipStyle = { background: '#101827', border: '1px solid rgba(148,163,184,.2)', borderRadius: 8, color: '#f8fafc', fontSize: 12 }
const axisTick = { fill: '#94a3b8', fontSize: 11 }

export function DistributionChart({
  data,
  width = '58%',
  height = 220,
  innerRadius = 58,
  outerRadius = 82,
}: {
  data: DistributionItem[]
  width?: number | `${number}%`
  height?: number
  innerRadius?: number
  outerRadius?: number
}) {
  return (
    <ResponsiveContainer width={width} height={height}>
      <PieChart><Pie data={data} innerRadius={innerRadius} outerRadius={outerRadius} dataKey="value" paddingAngle={3}>{data.map((item) => <Cell key={item.name} fill={item.color} />)}</Pie><Tooltip contentStyle={tooltipStyle} /></PieChart>
    </ResponsiveContainer>
  )
}

export function ActivityChart({ data }: { data: ActivityItem[] }) {
  return (
    <ResponsiveContainer width="100%" height={230}>
      <AreaChart data={data} margin={{ left: 0, right: 12, top: 10 }}>
        <defs><linearGradient id="activityFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#14b8a6" stopOpacity={0.24} /><stop offset="100%" stopColor="#14b8a6" stopOpacity={0} /></linearGradient></defs>
        <CartesianGrid stroke="#26364a" strokeDasharray="3 4" /><XAxis dataKey="month" tick={axisTick} axisLine={false} tickLine={false} />
        <YAxis yAxisId="left" allowDecimals={false} tick={axisTick} axisLine={false} tickLine={false} /><YAxis yAxisId="right" orientation="right" domain={[0, 100]} tick={axisTick} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={tooltipStyle} /><Area yAxisId="left" type="monotone" dataKey="scans" name="Scans" stroke="#14b8a6" fill="url(#activityFill)" strokeWidth={2} /><Area yAxisId="right" type="monotone" dataKey="score" name="Score" stroke="#38bdf8" fill="transparent" strokeWidth={2} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

export function ScoreTrendChart({ data }: { data: TrendItem[] }) {
  return (
    <ResponsiveContainer width="100%" height={260}>
      <AreaChart data={data} margin={{ top: 12, right: 10, left: 0 }}>
        <defs><linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#38bdf8" stopOpacity={0.22} /><stop offset="100%" stopColor="#38bdf8" stopOpacity={0} /></linearGradient></defs>
        <CartesianGrid stroke="#26364a" strokeDasharray="3 4" /><XAxis dataKey="date" tick={axisTick} axisLine={false} tickLine={false} /><YAxis domain={[0, 100]} tick={axisTick} axisLine={false} tickLine={false} /><Tooltip contentStyle={tooltipStyle} />
        <Area type="monotone" dataKey="score" stroke="#38bdf8" fill="url(#scoreFill)" strokeWidth={2} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

export function FrequencyChart({ data }: { data: TrendItem[] }) {
  return (
    <ResponsiveContainer width="100%" height={235}>
      <BarChart data={data} margin={{ top: 10, right: 6, left: -18 }}>
        <CartesianGrid stroke="#26364a" strokeDasharray="3 4" /><XAxis dataKey="date" tick={axisTick} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={axisTick} axisLine={false} tickLine={false} /><Tooltip contentStyle={tooltipStyle} /><Bar dataKey="findings" fill="#14b8a6" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}

export function VulnerableFilesChart({ data }: { data: BarItem[] }) {
  return (
    <ResponsiveContainer width="100%" height={235}>
      <BarChart data={data} layout="vertical" margin={{ top: 4, right: 12, left: 6 }}>
        <CartesianGrid stroke="#26364a" strokeDasharray="3 4" /><XAxis type="number" allowDecimals={false} tick={axisTick} axisLine={false} tickLine={false} /><YAxis dataKey="file" type="category" width={120} tick={axisTick} axisLine={false} tickLine={false} /><Tooltip contentStyle={tooltipStyle} /><Bar dataKey="value" fill="#38bdf8" radius={[0, 4, 4, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}
