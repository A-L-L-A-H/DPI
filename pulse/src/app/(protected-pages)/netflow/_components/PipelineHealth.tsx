import Card from '@/components/ui/Card'
import Tag from '@/components/ui/Tag'
import { PipelineDiagnostics } from '../_types'
import { HiCheckCircle, HiExclamationCircle, HiClock } from 'react-icons/hi'

interface PipelineHealthProps {
    data: PipelineDiagnostics | null
    loading: boolean
}

const PipelineHealth = ({ data, loading }: PipelineHealthProps) => {
    if (loading || !data) {
        return <Card>Loading diagnostics...</Card>
    }

    const components = [
        { name: 'Collector', status: 'Active', count: data.collector?.packets_processed, type: 'Packets' },
        { name: 'Parser', status: 'Active', count: data.parser?.records_processed, type: 'Records' },
        { name: 'Analyzer', status: 'Active', count: data.analyzer?.active_flows, type: 'Flows' },
        { name: 'Detector', status: 'Active', count: data.detector?.active_attacks, type: 'Attacks' },
    ]

    return (
        <Card>
            <h5 className="mb-4">System Health</h5>
            <div className="space-y-4">
                {components.map((comp, idx) => (
                    <div key={idx} className="flex items-center justify-between border-b border-gray-100 dark:border-gray-700 pb-2 last:border-0">
                        <div className="flex items-center gap-3">
                            <HiCheckCircle className="text-green-500 text-xl" />
                            <div>
                                <p className="font-semibold text-sm">{comp.name}</p>
                                <span className="text-xs text-gray-500">Processing {comp.type}</span>
                            </div>
                        </div>
                        <div className="text-right">
                            <Tag className="bg-green-100 text-green-700 mb-1">Running</Tag>
                            <p className="text-xs font-mono">{(comp.count || 0).toLocaleString()}</p>
                        </div>
                    </div>
                ))}
                
                <div className="mt-4 pt-4 border-t border-gray-100 dark:border-gray-700">
                    <h6 className="text-xs uppercase text-gray-500 mb-2">Protocol Stats</h6>
                    <div className="grid grid-cols-3 gap-2 text-center text-xs">
                        <div className="bg-gray-50 dark:bg-gray-800 p-2 rounded">
                            <span className="block font-bold text-blue-600">{data.netflow_v5?.packets || 0}</span>
                            <span className="text-gray-400">Netflow v5</span>
                        </div>
                        <div className="bg-gray-50 dark:bg-gray-800 p-2 rounded">
                            <span className="block font-bold text-purple-600">{data.netflow_v9?.packets || 0}</span>
                            <span className="text-gray-400">Netflow v9</span>
                        </div>
                        <div className="bg-gray-50 dark:bg-gray-800 p-2 rounded">
                            <span className="block font-bold text-orange-600">{data.ipfix?.packets || 0}</span>
                            <span className="text-gray-400">IPFIX</span>
                        </div>
                    </div>
                </div>
            </div>
        </Card>
    )
}

export default PipelineHealth
