import Card from '@/components/ui/Card'
import Tag from '@/components/ui/Tag'
import type { CheckIpResponse } from '../../../_services/analysis'

type IpIntelCardProps = {
    data: CheckIpResponse
}

const IpIntelCard = ({ data }: IpIntelCardProps) => {
    return (
        <Card className="mb-6">
            <div className="flex items-center justify-between mb-4">
                <h4 className="text-lg font-bold">{data.value}</h4>
                <div className="flex gap-2">
                    {data.found && <Tag className="bg-blue-100 text-blue-600">Known Client</Tag>}
                    {data.checks.threatMatch ? (
                        <Tag className="bg-red-100 text-red-600">Threat Detected</Tag>
                    ) : (
                        <Tag className="bg-emerald-100 text-emerald-600">Clean</Tag>
                    )}
                </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                    <h5 className="mb-2 text-gray-500 uppercase text-xs font-bold">Geolocation</h5>
                    <div className="space-y-1">
                        <div className="flex justify-between border-b py-1">
                            <span className="text-gray-600">Country</span>
                            <span className="font-medium">{data.geo.country || '-'}</span>
                        </div>
                        <div className="flex justify-between border-b py-1">
                            <span className="text-gray-600">City</span>
                            <span className="font-medium">{data.geo.city || '-'}</span>
                        </div>
                        <div className="flex justify-between border-b py-1">
                            <span className="text-gray-600">ASN</span>
                            <span className="font-medium">{data.asn?.asn ? `AS${data.asn.asn}` : '-'}</span>
                        </div>
                        <div className="flex justify-between border-b py-1">
                            <span className="text-gray-600">ISP/Org</span>
                            <span className="font-medium">{data.asn?.asnOrg || '-'}</span>
                        </div>
                    </div>
                </div>

                <div>
                    <h5 className="mb-2 text-gray-500 uppercase text-xs font-bold">Threat Intelligence</h5>
                    {data.threat.totalCategories > 0 ? (
                        <div className="flex flex-wrap gap-2">
                            {data.threat.categories.map((cat) => (
                                <Tag key={cat} className="bg-red-50 text-red-600 border-red-200">
                                    {cat}
                                </Tag>
                            ))}
                        </div>
                    ) : (
                        <p className="text-gray-500 italic">No threats detected in blocklists.</p>
                    )}
                </div>
            </div>
        </Card>
    )
}

export default IpIntelCard
