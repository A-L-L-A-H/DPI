export type ApiResponse<T> = {
    status: 'success' | 'failed'
    message: string
    data?: T
}

export const handleApiError = (error: any): ApiResponse<null> => {
    let message = 'An unexpected error occurred'

    if (error.response) {
        // The request was made and the server responded with a status code
        // that falls out of the range of 2xx
        message = error.response.data?.message || error.message || `Error ${error.response.status}`
    } else if (error.request) {
        // The request was made but no response was received
        message = 'No response received from server'
    } else {
        // Something happened in setting up the request that triggered an Error
        message = error.message
    }

    return {
        status: 'failed',
        message,
    }
}
