import { ADMIN, USER } from '@/constants/roles.constant'
import type { Routes } from '@/@types/routes'

const dpiRoute: Routes = {
    '/dpi/overview': {
        key: 'dpi.overview',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/logs': {
        key: 'dpi.logs',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/analysis/ip': {
        key: 'dpi.analysis.ip',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/analysis/domain': {
        key: 'dpi.analysis.domain',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/analysis/unmapped-asns': {
        key: 'dpi.analysis.unmapped-asns',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/analysis/uncategorized-domains': {
        key: 'dpi.analysis.uncategorized-domains',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/threats/blacklists': {
        key: 'dpi.threats.blacklists',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/threats/blocklist-sources': {
        key: 'dpi.threats.blocklist-sources',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/threats/feeds': {
        key: 'dpi.threats.feeds',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/conf/senders': {
        key: 'dpi.conf.senders',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/conf/ignored-domains': {
        key: 'dpi.conf.ignored-domains',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/conf/webhooks': {
        key: 'dpi.conf.webhooks',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/conf/system': {
        key: 'dpi.conf.system',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/datasets/ip': {
        key: 'dpi.datasets.ip',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/datasets/domain': {
        key: 'dpi.datasets.domain',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/analysis/category/:category': {
        key: 'dpi.analysis.category',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/dpi/logs/:senderIP': {
        key: 'dpi.logs.details',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
}

export default dpiRoute
