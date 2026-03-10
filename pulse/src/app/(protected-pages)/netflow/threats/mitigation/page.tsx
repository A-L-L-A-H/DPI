'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import Card from '@/components/ui/Card'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import { FormItem, FormContainer } from '@/components/ui/Form'
import { Field, Form, Formik } from 'formik'
import * as Yup from 'yup'
import { configureMikroTik } from '../../_services/serverAction'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { HiCheckCircle, HiServer, HiShieldCheck } from 'react-icons/hi'

const validationSchema = Yup.object().shape({
    address: Yup.string().required('Router address is required'),
    username: Yup.string().required('Username is required'),
    password: Yup.string().required('Password is required'),
})

const MitigationPage = () => {
    const [loading, setLoading] = useState(false)
    const [connected, setConnected] = useState(false)

    const handleSubmit = async (values: any) => {
        setLoading(true)
        try {
            const res = await configureMikroTik({
                address: values.address,
                username: values.username,
                password: values.password,
            })

            if (res.status === 'success') {
                toast.push(<Notification title="Success" type="success">Connected to MikroTik Router</Notification>)
                setConnected(true)
            } else {
                toast.push(<Notification title="Connection Failed" type="danger">{res.message}</Notification>)
                setConnected(false)
            }
        } catch (error) {
            toast.push(<Notification title="Error" type="danger">Failed to connect</Notification>)
        } finally {
            setLoading(false)
        }
    }

    return (
        <Container>
            <div className="max-w-2xl mx-auto">
                <div className="mb-8 text-center">
                    <h3 className="mb-2">Mitigation Configuration</h3>
                    <p className="text-gray-500">Configure connection to MikroTik RouterOS for automated mitigation.</p>
                </div>

                <Card>
                    <div className="flex items-center gap-4 mb-6 p-4 bg-blue-50 dark:bg-blue-900/20 rounded-lg border border-blue-100 dark:border-blue-800">
                        <div className="p-3 bg-blue-100 dark:bg-blue-800 rounded-full text-blue-600 dark:text-blue-100">
                            <HiServer className="text-2xl" />
                        </div>
                        <div>
                            <h6 className="font-bold text-blue-900 dark:text-blue-100">RouterOS Integration</h6>
                            <p className="text-sm text-blue-700 dark:text-blue-300">
                                Connect your MikroTik router to enable automated IP blocking and firewall rule management directly from the dashboard.
                            </p>
                        </div>
                    </div>

                    <Formik
                        initialValues={{
                            address: '',
                            username: '',
                            password: '',
                        }}
                        validationSchema={validationSchema}
                        onSubmit={handleSubmit}
                    >
                        {({ errors, touched }) => (
                            <Form>
                                <FormContainer>
                                    <FormItem
                                        label="Router Address (IP:Port)"
                                        invalid={Boolean(errors.address && touched.address)}
                                        errorMessage={errors.address}
                                    >
                                        <Field
                                            type="text"
                                            name="address"
                                            placeholder="e.g. 192.168.88.1:8728"
                                            component={Input}
                                        />
                                    </FormItem>
                                    <FormItem
                                        label="Username"
                                        invalid={Boolean(errors.username && touched.username)}
                                        errorMessage={errors.username}
                                    >
                                        <Field
                                            type="text"
                                            name="username"
                                            placeholder="admin"
                                            component={Input}
                                        />
                                    </FormItem>
                                    <FormItem
                                        label="Password"
                                        invalid={Boolean(errors.password && touched.password)}
                                        errorMessage={errors.password}
                                    >
                                        <Field
                                            type="password"
                                            name="password"
                                            placeholder="••••••••"
                                            component={Input}
                                        />
                                    </FormItem>

                                    <div className="mt-6">
                                        <Button 
                                            block 
                                            variant="solid" 
                                            type="submit" 
                                            loading={loading}
                                            icon={connected ? <HiCheckCircle /> : <HiShieldCheck />}
                                            color={connected ? 'green-600' : 'blue-600'}
                                        >
                                            {connected ? 'Connected Successfully' : 'Connect & Configure'}
                                        </Button>
                                    </div>
                                </FormContainer>
                            </Form>
                        )}
                    </Formik>
                </Card>
            </div>
        </Container>
    )
}

export default MitigationPage
