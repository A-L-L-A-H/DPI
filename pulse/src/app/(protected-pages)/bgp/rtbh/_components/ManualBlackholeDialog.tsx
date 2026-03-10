'use client'

import { useState } from 'react'
import Button from '@/components/ui/Button'
import Dialog from '@/components/ui/Dialog'
import Input from '@/components/ui/Input'
import { FormItem, FormContainer } from '@/components/ui/Form'
import { Field, Form, Formik } from 'formik'
import * as Yup from 'yup'
import { addRtbhRouteServerAction } from '../_services/serverAction'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const validationSchema = Yup.object().shape({
    prefix: Yup.string()
        .required('IP Address or CIDR is required')
        .matches(
            /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/(?:3[0-2]|[12]?[0-9]))?$/,
            'Invalid IP address or CIDR format'
        ),
    duration: Yup.number().min(1, 'Minimum duration is 1 minute').required('Duration is required'),
})

interface ManualBlackholeDialogProps {
    isOpen: boolean
    onClose: () => void
    onSuccess: () => void
}

const ManualBlackholeDialog = ({ isOpen, onClose, onSuccess }: ManualBlackholeDialogProps) => {
    const [loading, setLoading] = useState(false)

    const handleSubmit = async (values: { prefix: string; duration: number }) => {
        setLoading(true)
        try {
            const res = await addRtbhRouteServerAction({
                prefix: values.prefix,
                duration: values.duration,
                source: 'api' // Explicitly mark as manual/api source
            })

            if (res.status === 'success') {
                toast.push(<Notification title="Success" type="success">Route added successfully</Notification>)
                onSuccess()
                onClose()
            } else {
                toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
            }
        } catch (error) {
            toast.push(<Notification title="Error" type="danger">Failed to add route</Notification>)
        } finally {
            setLoading(false)
        }
    }

    return (
        <Dialog isOpen={isOpen} onClose={onClose} width={400}>
            <h5 className="mb-4">Manual Blackhole</h5>
            <Formik
                initialValues={{ prefix: '', duration: 60 }}
                validationSchema={validationSchema}
                onSubmit={handleSubmit}
            >
                {({ errors, touched }) => (
                    <Form>
                        <FormContainer>
                            <FormItem
                                label="IP Prefix / CIDR"
                                invalid={Boolean(errors.prefix && touched.prefix)}
                                errorMessage={errors.prefix}
                            >
                                <Field
                                    type="text"
                                    name="prefix"
                                    placeholder="e.g. 192.168.1.1 or 10.0.0.0/24"
                                    component={Input}
                                />
                            </FormItem>
                            <FormItem
                                label="Duration (Minutes)"
                                invalid={Boolean(errors.duration && touched.duration)}
                                errorMessage={errors.duration}
                            >
                                <Field
                                    type="number"
                                    name="duration"
                                    placeholder="60"
                                    component={Input}
                                />
                                <span className="text-xs text-gray-400 mt-1">
                                    Route will automatically expire after this duration.
                                </span>
                            </FormItem>
                            <div className="flex justify-end gap-2 mt-4">
                                <Button type="button" onClick={onClose}>Cancel</Button>
                                <Button variant="solid" color="red-600" type="submit" loading={loading}>
                                    Blackhole Now
                                </Button>
                            </div>
                        </FormContainer>
                    </Form>
                )}
            </Formik>
        </Dialog>
    )
}

export default ManualBlackholeDialog
