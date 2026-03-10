'use client'

import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import IgnoredDomainsEditor from './_components/IgnoredDomainsEditor'

const DpiIgnoredDomainsPage = () => {
    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-4">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>Ignored Domains</h3>
                    </div>
                    <div className="text-gray-500 mb-2">
                        Domains in this list will be excluded from processing, statistics, and threat detection.
                        Useful for filtering out internal traffic or noisy domains.
                    </div>
                    <IgnoredDomainsEditor />
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default DpiIgnoredDomainsPage
