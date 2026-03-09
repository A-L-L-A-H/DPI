import PocketBase from 'pocketbase'

const pbUrl = process.env.HUB_AUTH_URL

export const createPocketBaseClient = () => {
    return new PocketBase(pbUrl)
}
