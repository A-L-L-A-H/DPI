import Card from '@/components/ui/Card'
import { RtbhLog } from '../_types'
import { format } from 'date-fns'

interface LiveLogsProps {
    logs: RtbhLog[]
    loading: boolean
}

const LiveLogsWidget = ({ logs, loading }: LiveLogsProps) => {
    const getLogColor = (type: string) => {
        switch (type) {
            case 'info': return 'text-blue-500'
            case 'warning': return 'text-amber-500'
            case 'error':
            case 'danger': return 'text-red-500'
            default: return 'text-gray-500'
        }
    }

    return (
        <Card className="h-full flex flex-col">
            <div className="flex justify-between items-center mb-4">
                <h5>Live Logs</h5>
                <span className="text-xs text-gray-400">Realtime Activity</span>
            </div>
            <div className="flex-1 overflow-y-auto pr-2 max-h-[300px] space-y-2 font-mono text-xs">
                {loading && logs.length === 0 ? (
                    <div className="text-center text-gray-400 py-4">Loading logs...</div>
                ) : logs.length === 0 ? (
                    <div className="text-center text-gray-400 py-4 italic">No activity recorded</div>
                ) : (
                    logs.map((log, index) => (
                        <div key={index} className="flex gap-3 hover:bg-gray-50 dark:hover:bg-gray-800 p-2 rounded transition-colors">
                            <span className="text-gray-400 whitespace-nowrap">
                                {format(new Date(log.timestamp), 'HH:mm:ss')}
                            </span>
                            <span className={`${getLogColor(log.type)} break-all`}>
                                {log.message}
                            </span>
                        </div>
                    ))
                )}
            </div>
        </Card>
    )
}

export default LiveLogsWidget
