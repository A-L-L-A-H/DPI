'use client'

import { useState } from 'react'
import Button from '@/components/ui/Button'
import Dialog from '@/components/ui/Dialog'
import Input from '@/components/ui/Input'
import Select from '@/components/ui/Select'
import { FormItem, FormContainer } from '@/components/ui/Form'
import { Field, Form, Formik } from 'formik'
import * as Yup from 'yup'
import { addBgpPeerServerAction, updateBgpPeerServerAction } from '../_services/serverAction'
import { BgpPeer } from '../_types'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const validationSchema = Yup.object().shape({
    address: Yup.string()
        .required('IP Address is required')
        .matches(
            /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/,
            'Invalid IP address format'
        ),
    asn: Yup.number()
        .required('ASN is required')
        .min(1, 'Invalid ASN')
        .max(4294967295, 'Invalid ASN'),
    tenant_name: Yup.string().optional(),
    route_types: Yup.array().of(Yup.string()).min(1, 'Select at least one route type'),
})

interface PeerDialogProps {
    isOpen: boolean
    onClose: () => void
    onSuccess: (newPeer?: { address: string; asn: number }) => void
    editData?: BgpPeer | null
}

const routeTypeOptions = [
    { value: 'dynamic', label: 'Dynamic (Threats)' },
    { value: 'static', label: 'Static (Blacklists)' },
]

const PeerDialog = ({ isOpen, onClose, onSuccess, editData }: PeerDialogProps) => {
    const [loading, setLoading] = useState(false)
    const isEdit = !!editData

    const initialValues = {
        address: editData?.address || '',
        asn: editData?.asn || '',
        tenant_name: editData?.tenant_name || '',
        route_types: editData?.route_types?.length 
            ? editData.route_types.map(t => ({ value: t, label: t === 'dynamic' ? 'Dynamic' : 'Static' }))
            : [{ value: 'dynamic', label: 'Dynamic' }],
    }

    const handleSubmit = async (values: any) => {
        setLoading(true)
        const payload = {
            address: values.address,
            asn: Number(values.asn),
            tenant_name: values.tenant_name,
            route_types: values.route_types.map((t: any) => t.value),
        }

        try {
            let res
            if (isEdit && editData) {
                res = await updateBgpPeerServerAction({
                    ...payload,
                    old_address: editData.address
                })
            } else {
                res = await addBgpPeerServerAction(payload)
            }

            if (res.status === 'success') {
                toast.push(<Notification title="Success" type="success">{isEdit ? 'Peer updated' : 'Peer added'} successfully</Notification>)
                onSuccess(isEdit ? undefined : { address: payload.address, asn: payload.asn })
                onClose()
            } else {
                toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
            }
        } catch (error) {
            toast.push(<Notification title="Error" type="danger">Failed to save peer</Notification>)
        } finally {
            setLoading(false)
        }
    }

    return (
        <Dialog isOpen={isOpen} onClose={onClose} width={500}>
            <h5 className="mb-4">{isEdit ? 'Edit Neighbor' : 'Add BGP Neighbor'}</h5>
            <Formik
                initialValues={initialValues}
                validationSchema={validationSchema}
                onSubmit={handleSubmit}
                enableReinitialize
            >
                {({ values, errors, touched, setFieldValue }) => (
                    <Form>
                        <FormContainer>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                <FormItem
                                    label="Neighbor IP"
                                    invalid={Boolean(errors.address && touched.address)}
                                    errorMessage={errors.address as string}
                                >
                                    <Field
                                        type="text"
                                        name="address"
                                        placeholder="e.g. 192.168.1.1"
                                        component={Input}
                                        disabled={isEdit} // Primary key usually not editable directly
                                    />
                                </FormItem>
                                <FormItem
                                    label="Remote ASN"
                                    invalid={Boolean(errors.asn && touched.asn)}
                                    errorMessage={errors.asn as string}
                                >
                                    <Field
                                        type="number"
                                        name="asn"
                                        placeholder="e.g. 65001"
                                        component={Input}
                                    />
                                </FormItem>
                            </div>

                            <FormItem
                                label="Tenant / Description"
                                invalid={Boolean(errors.tenant_name && touched.tenant_name)}
                                errorMessage={errors.tenant_name as string}
                            >
                                <Field
                                    type="text"
                                    name="tenant_name"
                                    placeholder="e.g. ISP-A Uplink"
                                    component={Input}
                                />
                            </FormItem>

                            <FormItem
                                label="Route Types"
                                invalid={Boolean(errors.route_types && touched.route_types)}
                                errorMessage={errors.route_types as string}
                            >
                                <Select
                                    isMulti
                                    placeholder="Select types..."
                                    options={routeTypeOptions}
                                    value={values.route_types}
                                    onChange={(option) => setFieldValue('route_types', option)}
                                />
                            </FormItem>

                            <div className="flex justify-end gap-2 mt-6">
                                <Button type="button" onClick={onClose}>Cancel</Button>
                                <Button variant="solid" type="submit" loading={loading}>
                                    {isEdit ? 'Save Changes' : 'Add Neighbor'}
                                </Button>
                            </div>
                        </FormContainer>
                    </Form>
                )}
            </Formik>
        </Dialog>
    )
}

export default PeerDialog
