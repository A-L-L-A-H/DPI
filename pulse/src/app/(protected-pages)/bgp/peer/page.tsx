import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import BgpPeerTable from './_components/BgpPeerTable'

const BgpPeerPage = () => {
    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-4">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>BGP Peer</h3>
                    </div>
                    <BgpPeerTable />
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default BgpPeerPage
