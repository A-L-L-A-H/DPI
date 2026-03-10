'use client'

import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import BlacklistTable from './_components/BlacklistTable'

const DpiBlacklistsPage = () => {
    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-4">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>Blacklists</h3>
                    </div>
                    <div className="text-gray-500 mb-2">
                        Comprehensive list of malicious IPs, Domains, and CIDRs currently blocked by the system.
                    </div>
                    <BlacklistTable />
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default DpiBlacklistsPage
