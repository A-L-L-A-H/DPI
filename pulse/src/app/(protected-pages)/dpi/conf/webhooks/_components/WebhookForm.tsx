'use client'

import { useState } from 'react'
import { FormItem, FormContainer } from '@/components/ui/Form'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import Select from '@/components/ui/Select'
import Switcher from '@/components/ui/Switcher'
import { Field, Form, Formik } from 'formik'
import * as Yup from 'yup'
import type { WebhookRule } from '../../../_services/webhooks'

type WebhookFormProps = {
    initialData?: Partial<WebhookRule>
    onSubmit: (values: Partial<WebhookRule>) => void
    onCancel: () => void
    isSubmitting?: boolean
}

const validationSchema = Yup.object().shape({
    name: Yup.string().required('Name is required'),
    type: Yup.string().oneOf(['telegram', 'url'], 'Invalid type').required('Type is required'),
    cooldownMs: Yup.number().min(1000, 'Minimum 1000ms').required('Cooldown is required'),
    // Conditional validation logic would be more complex here, keeping it simple for now
})

const WebhookForm = ({ initialData, onSubmit, onCancel, isSubmitting }: WebhookFormProps) => {
    const isEdit = !!initialData?.id

    return (
        <Formik
            initialValues={{
                name: initialData?.name || '',
                type: initialData?.type || 'telegram',
                enabled: initialData?.enabled !== undefined ? initialData.enabled : true,
                cooldownMs: initialData?.cooldownMs || 60000,
                telegram: {
                    botToken: initialData?.telegram?.botToken || '',
                    chatId: initialData?.telegram?.chatId || '',
                    parseMode: initialData?.telegram?.parseMode || 'HTML',
                },
                url: {
                    endpoint: initialData?.url?.endpoint || '',
                    method: initialData?.url?.method || 'POST',
                },
                triggers: {
                    qpmThreshold: initialData?.triggers?.qpmThreshold || 1000,
                    minThreatCount: initialData?.triggers?.minThreatCount || 1,
                }
            }}
            validationSchema={validationSchema}
            onSubmit={(values) => {
                // Clean up data based on type
                const payload: any = {
                    ...values,
                    triggers: {
                        ...values.triggers,
                        // Convert to numbers
                        qpmThreshold: Number(values.triggers.qpmThreshold),
                        minThreatCount: Number(values.triggers.minThreatCount),
                    }
                }
                
                if (values.type === 'telegram') {
                    delete payload.url
                } else {
                    delete payload.telegram
                }
                
                onSubmit(payload)
            }}
        >
            {({ values, touched, errors }) => (
                <Form>
                    <FormContainer>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <FormItem
                                label="Name"
                                invalid={Boolean(errors.name && touched.name)}
                                errorMessage={errors.name}
                            >
                                <Field
                                    type="text"
                                    autoComplete="off"
                                    name="name"
                                    placeholder="Alert Name"
                                    component={Input}
                                />
                            </FormItem>
                            
                            <FormItem
                                label="Type"
                                invalid={Boolean(errors.type && touched.type)}
                                errorMessage={errors.type}
                            >
                                <Field name="type">
                                    {({ field, form }: any) => (
                                        <Select
                                            field={field}
                                            form={form}
                                            options={[
                                                { value: 'telegram', label: 'Telegram' },
                                                { value: 'url', label: 'Webhook URL' },
                                            ]}
                                            value={[
                                                { value: 'telegram', label: 'Telegram' },
                                                { value: 'url', label: 'Webhook URL' },
                                            ].find(option => option.value === field.value)}
                                            onChange={(option: any) => form.setFieldValue(field.name, option.value)}
                                        />
                                    )}
                                </Field>
                            </FormItem>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <FormItem
                                label="Cooldown (ms)"
                                invalid={Boolean(errors.cooldownMs && touched.cooldownMs)}
                                errorMessage={errors.cooldownMs as string}
                            >
                                <Field
                                    type="number"
                                    name="cooldownMs"
                                    placeholder="60000"
                                    component={Input}
                                />
                            </FormItem>

                            <FormItem label="Enabled">
                                <Field name="enabled">
                                    {({ field, form }: any) => (
                                        <Switcher
                                            checked={field.value}
                                            onChange={(checked) => form.setFieldValue(field.name, checked)}
                                        />
                                    )}
                                </Field>
                            </FormItem>
                        </div>

                        {values.type === 'telegram' && (
                            <div className="p-4 border rounded-lg bg-gray-50 dark:bg-gray-800 mb-4">
                                <h4 className="mb-4 text-base">Telegram Settings</h4>
                                <FormItem
                                    label="Bot Token"
                                >
                                    <Field
                                        type="text"
                                        name="telegram.botToken"
                                        placeholder="123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
                                        component={Input}
                                    />
                                </FormItem>
                                <FormItem
                                    label="Chat ID"
                                >
                                    <Field
                                        type="text"
                                        name="telegram.chatId"
                                        placeholder="-100123456789"
                                        component={Input}
                                    />
                                </FormItem>
                            </div>
                        )}

                        {values.type === 'url' && (
                            <div className="p-4 border rounded-lg bg-gray-50 dark:bg-gray-800 mb-4">
                                <h4 className="mb-4 text-base">URL Settings</h4>
                                <FormItem
                                    label="Endpoint URL"
                                >
                                    <Field
                                        type="text"
                                        name="url.endpoint"
                                        placeholder="https://api.example.com/webhook"
                                        component={Input}
                                    />
                                </FormItem>
                                <FormItem
                                    label="Method"
                                >
                                    <Field name="url.method">
                                        {({ field, form }: any) => (
                                            <Select
                                                field={field}
                                                form={form}
                                                options={[
                                                    { value: 'POST', label: 'POST' },
                                                    { value: 'PUT', label: 'PUT' },
                                                    { value: 'GET', label: 'GET' },
                                                ]}
                                                value={{ value: field.value, label: field.value }}
                                                onChange={(option: any) => form.setFieldValue(field.name, option.value)}
                                            />
                                        )}
                                    </Field>
                                </FormItem>
                            </div>
                        )}

                        <div className="p-4 border rounded-lg bg-gray-50 dark:bg-gray-800 mb-4">
                            <h4 className="mb-4 text-base">Triggers</h4>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                <FormItem label="Min Threat Count">
                                    <Field
                                        type="number"
                                        name="triggers.minThreatCount"
                                        component={Input}
                                    />
                                </FormItem>
                                <FormItem label="QPM Threshold (for High QPM alert)">
                                    <Field
                                        type="number"
                                        name="triggers.qpmThreshold"
                                        component={Input}
                                    />
                                </FormItem>
                            </div>
                        </div>

                        <div className="flex justify-end gap-2 mt-4">
                            <Button type="button" onClick={onCancel} disabled={isSubmitting}>
                                Cancel
                            </Button>
                            <Button variant="solid" type="submit" loading={isSubmitting}>
                                {isEdit ? 'Update' : 'Create'}
                            </Button>
                        </div>
                    </FormContainer>
                </Form>
            )}
        </Formik>
    )
}

export default WebhookForm
