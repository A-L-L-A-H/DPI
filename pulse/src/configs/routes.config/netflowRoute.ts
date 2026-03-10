import { ADMIN, USER } from '@/constants/roles.constant'
import type { Routes } from '@/@types/routes'

const netflowRoute: Routes = {
    '/netflow/dashboard': {
        key: 'netflow.dashboard',
        authority: [ADMIN, USER],
    },
    '/netflow/analysis/top-talkers': {
        key: 'netflow.analysis.top-talkers',
        authority: [ADMIN, USER],
    },
    '/netflow/analysis/flows': {
        key: 'netflow.analysis.flows',
        authority: [ADMIN, USER],
    },
    '/netflow/analysis/ip': {
        key: 'netflow.analysis.ip',
        authority: [ADMIN, USER],
    },
    '/netflow/threats/attacks': {
        key: 'netflow.threats.attacks',
        authority: [ADMIN, USER],
    },
    '/netflow/threats/mitigation': {
        key: 'netflow.threats.mitigation',
        authority: [ADMIN, USER],
    },
    '/netflow/system/diagnostics': {
        key: 'netflow.system.diagnostics',
        authority: [ADMIN, USER],
    },
}

export default netflowRoute
