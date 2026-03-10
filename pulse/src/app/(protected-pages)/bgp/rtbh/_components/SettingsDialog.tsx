'use client'

import { useState, useEffect } from 'react'
import Button from '@/components/ui/Button'
import Dialog from '@/components/ui/Dialog'
import Input from '@/components/ui/Input'
import { FormItem, FormContainer } from '@/components/ui/Form'
import { Field, Form, Formik } from 'formik'
import * as Yup from 'yup'
import { getRtbhConfigServerAction, updateRtbhConfigServerAction } from '../_services/serverAction'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const validationSchema = Yup.object().shape({
    local_as: Yup.number()
        .required('Local ASN is required')
        .min(1, 'Invalid ASN'),
    router_id: Yup.string()
        .required('Router ID is required')
        .matches(
            /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/,
            'Invalid IP format for Router ID'
        ),
})

interface ConfigDialogProps {
    isOpen: boolean
    onClose: () => void
}

const SettingsDialog = ({ isOpen, onClose }: ConfigDialogProps) => {
    const [loading, setLoading] = useState(false)
    const [fetching, setFetching] = useState(false)
    const [initialValues, setInitialValues] = useState({
        local_as: 65001,
        router_id: '',
    })

    useEffect(() => {
        if (isOpen) {
            const fetchConfig = async () => {
                setFetching(true)
                const res = await getRtbhConfigServerAction()
                if (res.status === 'success' && res.data) {
                    setInitialValues({
                        local_as: res.data.local_as,
                        router_id: res.data.router_id,
                    })
                }
                setFetching(false)
            }
            fetchConfig()
        }
    }, [isOpen])

    const handleSubmit = async (values: any) => {
        if (!confirm('Changing these settings will RESTART the BGP service. Are you sure?')) return

        setLoading(true)
        try {
            const res = await updateRtbhConfigServerAction({
                local_as: Number(values.local_as),
                router_id: values.router_id,
            })

            if (res.status === 'success') {
                toast.push(<Notification title="Success" type="success">Configuration saved. Service restarting...</Notification>)
                onClose()
                // Optional: Reload page after delay
                setTimeout(() => window.location.reload(), 3000)
            } else {
                toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
            }
        } catch (error) {
            toast.push(<Notification title="Error" type="danger">Failed to save config</Notification>)
        } finally {
            setLoading(false)
        }
    }

    return (
        <Dialog isOpen={isOpen} onClose={onClose} width={500}>
            <h5 className="mb-4">System Configuration</h5>
            <p className="mb-6 text-sm text-gray-500">
                Update global BGP settings. Warning: Saving changes will restart the BGP service and drop all connections momentarily.
            </p>

            {fetching ? (
                <div className="flex justify-center py-8">Loading configuration...</div>
            ) : (
                <Formik
                    initialValues={initialValues}
                    validationSchema={validationSchema}
                    onSubmit={handleSubmit}
                    enableReinitialize
                >
                    {({ errors, touched }) => (
                        <Form>
                            <FormContainer>
                                <FormItem
                                    label="Local ASN"
                                    invalid={Boolean(errors.local_as && touched.local_as)}
                                    errorMessage={errors.local_as}
                                >
                                    <Field
                                        type="number"
                                        name="local_as"
                                        placeholder="e.g. 65001"
                                        component={Input}
                                    />
                                </FormItem>
                                <FormItem
                                    label="Router ID (Server IP)"
                                    invalid={Boolean(errors.router_id && touched.router_id)}
                                    errorMessage={errors.router_id}
                                >
                                    <Field
                                        type="text"
                                        name="router_id"
                                        placeholder="e.g. 192.168.1.10"
                                        component={Input}
                                    />
                                </FormItem>
                                <div className="flex justify-end gap-2 mt-6">
                                    <Button type="button" onClick={onClose}>Cancel</Button>
                                    <Button variant="solid" color="red-600" type="submit" loading={loading}>
                                        Save & Restart
                                    </Button>
                                </div>
                            </FormContainer>
                        </Form>
                    )}
                </Formik>
            )}
        </Dialog>
    )
}

export default SettingsDialog
