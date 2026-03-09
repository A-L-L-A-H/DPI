'use server'
import type { SignInCredential } from '@/@types/auth'
import { createPocketBaseClient } from '@/services/pocketbase'

const validateCredential = async (values: SignInCredential) => {
    const { email, password } = values

    try {
        const pb = createPocketBaseClient()
        let authData
        let isSuperUser = false

        try {
            // Try authenticating as a regular user first
            authData = await pb
                .collection('users')
                .authWithPassword(email, password)
        } catch (error) {
            // If user login fails, check if it's a superuser attempt
            if (email === process.env.HUB_AUTH_SUPERUSER_USERNAME) {
                try {
                    // Try authenticating as superuser
                    // Note: In newer PocketBase versions, admins are in '_superusers' collection
                    // We can use pb.collection('_superusers') or pb.admins
                    authData = await pb
                        .collection('_superusers')
                        .authWithPassword(email, password)
                    isSuperUser = true
                } catch (adminError) {
                    console.error('PocketBase superuser login failed:', adminError)
                    return undefined
                }
            } else {
                console.error('PocketBase login error:', error)
                return undefined
            }
        }

        if (!authData?.record) {
            return undefined
        }

        const user = authData.record
        // Grant admin authority if it's a superuser
        const authority = isSuperUser ? ['admin', 'user'] : ['user']

        return {
            id: user.id,
            userName:
                user.username || user.name || user.email.split('@')[0] || '',
            email: user.email,
            authority,
            avatar: user.avatar ? pb.files.getUrl(user, user.avatar) : '',
        }
    } catch (error) {
        console.error('PocketBase login error:', error)
        return undefined
    }
}

export default validateCredential
