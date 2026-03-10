'use client'

import { useEffect } from 'react'
import Dialog from '@/components/ui/Dialog'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import Switcher from '@/components/ui/Switcher'
import { useForm, Controller } from 'react-hook-form'
import { updateSenderHost, type SenderHost } from '../../../_services/config'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

type SenderEditDialogProps = {
    isOpen: boolean
    onClose: (refresh?: boolean) => void
    sender: SenderHost | null
}

type FormSchema = {
    senderIP: string
    hostname: string
    description: string
    location: string
    permit: boolean
}

const SenderEditDialog = ({ isOpen, onClose, sender }: SenderEditDialogProps) => {
    const { register, handleSubmit, control, reset, setValue } = useForm<FormSchema>()

    useEffect(() => {
        if (sender) {
            setValue('senderIP', sender.senderIP)
            setValue('hostname', sender.hostname)
            setValue('description', sender.description || '')
            setValue('location', sender.location || '')
            setValue('permit', sender.permit)
        } else {
            reset({
                senderIP: '',
                hostname: '',
                description: '',
                location: '',
                permit: true,
            })
        }
    }, [sender, isOpen, setValue, reset])

    const onSubmit = async (values: FormSchema) => {
        const response = await updateSenderHost(values)
        if (response.status === 'success') {
            toast.push(
                <Notification title="Success" type="success">
                    Sender updated successfully
                </Notification>
            )
            onClose(true)
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to update sender'}
                </Notification>
            )
        }
    }

    return (
        <Dialog isOpen={isOpen} onClose={() => onClose()} onRequestClose={() => onClose()}>
            <h5 className="mb-4">{sender ? 'Edit Sender' : 'Add Sender'}</h5>
            <form onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-4">
                <div>
                    <label className="font-semibold mb-1 block">Sender IP</label>
                    <Input 
                        {...register('senderIP', { required: true })} 
                        placeholder="e.g. 10.10.10.5"
                        disabled={!!sender} // Cannot change IP when editing
                    />
                </div>
                <div>
                    <label className="font-semibold mb-1 block">Hostname</label>
                    <Input 
                        {...register('hostname', { required: true })} 
                        placeholder="e.g. core-router-01"
                    />
                </div>
                <div>
                    <label className="font-semibold mb-1 block">Description</label>
                    <Input 
                        {...register('description')} 
                        placeholder="Optional description"
                    />
                </div>
                <div>
                    <label className="font-semibold mb-1 block">Location</label>
                    <Input 
                        {...register('location')} 
                        placeholder="e.g. Data Center A"
                    />
                </div>
                <div className="flex items-center justify-between">
                    <label className="font-semibold">Allowed (Permit)</label>
                    <Controller
                        name="permit"
                        control={control}
                        render={({ field }) => (
                            <Switcher 
                                checked={field.value} 
                                onChange={(checked) => field.onChange(!checked)}
                            />
                        )}
                    />
                </div>
                <div className="text-right mt-4">
                    <Button className="mr-2" variant="plain" type="button" onClick={() => onClose()}>
                        Cancel
                    </Button>
                    <Button variant="solid" type="submit">
                        Save
                    </Button>
                </div>
            </form>
        </Dialog>
    )
}

export default SenderEditDialog
