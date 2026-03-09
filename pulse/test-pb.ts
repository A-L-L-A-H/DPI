import PocketBase from 'pocketbase'

const pbUrl = 'http://auth-beta.avatar.net.id'
const email = 'bjo163@gmail.com'
const password = 'Youknowm@2025'

async function testLogin() {
    console.log(`Connecting to ${pbUrl}...`)
    try {
        const pb = new PocketBase(pbUrl)
        const authData = await pb.collection('users').authWithPassword(email, password)
        
        console.log('Login successful!')
        console.log('User ID:', authData.record.id)
        console.log('Email:', authData.record.email)
        console.log('Token:', authData.token.substring(0, 20) + '...')
    } catch (error) {
        console.error('Login failed:', error)
    }
}

testLogin()
