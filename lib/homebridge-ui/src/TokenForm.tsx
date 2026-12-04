import { useEffect, useState } from 'react'
import '@homebridge/plugin-ui-utils/ui.interface'

const { homebridge } = window

export type AuthMethod = 'legacy' | 'oauth'

export default function TokenForm({
  initialAuthMethod = 'legacy',
  onRefreshToken,
}: {
  initialAuthMethod?: AuthMethod
  onRefreshToken(token: string, authMethod: AuthMethod): any
}) {
  const [loading, setLoading] = useState(false),
    [loginInfo, setLoginInfo] = useState<
      | {
          email: string
          password: string
          authMethod: AuthMethod
          codePrompt: string
        }
      | undefined
    >()

  useEffect(() => {
    if (loading) {
      homebridge.showSpinner()
    } else {
      homebridge.hideSpinner()
    }
  }, [loading])

  useEffect(() => {
    if (loginInfo) {
      const form = homebridge.createForm(
        {
          schema: {
            type: 'object',
            properties: {
              code: {
                title: 'Code',
                type: 'string',
                required: true,
                description: loginInfo.codePrompt,
              },
            },
          },
        },
        {},
        'Link Account',
        'Change Email'
      )

      form.onSubmit(async ({ code }) => {
        setLoading(true)

        try {
          const { refreshToken, authMethod } = await homebridge.request(
            '/token',
            {
              email: loginInfo.email,
              password: loginInfo.password,
              authMethod: loginInfo.authMethod,
              code,
            }
          )

          onRefreshToken(refreshToken, authMethod || loginInfo.authMethod)
        } catch (e: any) {
          // eslint-disable-next-line no-console
          console.error(e)
          homebridge.toast.error(e.message, 'Failed to Link Account')
        } finally {
          setLoading(false)
        }
      })

      form.onCancel(() => setLoginInfo(undefined))
    } else {
      const form = homebridge.createForm(
        {
          schema: {
            type: 'object',
            properties: {
              authMethod: {
                title: 'Authentication Method',
                type: 'string',
                default: initialAuthMethod,
                required: true,
                description:
                  'Choose OAuth to control garage doors and to use authenticator-app 2FA.',
                oneOf: [
                  {
                    title: 'Legacy session cookie (default)',
                    enum: ['legacy'],
                  },
                  {
                    title:
                      'OAuth (required for garage doors & authenticator-app 2FA)',
                    enum: ['oauth'],
                  },
                ],
              },
              email: {
                title: 'Email',
                type: 'string',
                'x-schema-form': {
                  type: 'email',
                },
                required: true,
              },
              password: {
                title: 'Password',
                type: 'string',
                'x-schema-form': {
                  type: 'password',
                },
                required: true,
              },
            },
          },
        },
        { authMethod: initialAuthMethod },
        'Log In'
      )

      form.onSubmit(async ({ email, password, authMethod }) => {
        const selectedMethod: AuthMethod =
          authMethod === 'oauth' ? 'oauth' : 'legacy'
        setLoading(true)
        await new Promise((r) => setTimeout(r, 1000))

        try {
          const response = (await homebridge.request('/send-code', {
            email,
            password,
            authMethod: selectedMethod,
          })) as
            | { codePrompt: string; authMethod?: AuthMethod }
            | { refreshToken: string; authMethod?: AuthMethod }

          if ('refreshToken' in response) {
            // didn't need 2fa, return token without asking for code
            onRefreshToken(
              response.refreshToken,
              response.authMethod || selectedMethod
            )
          } else {
            setLoginInfo({
              email,
              password,
              authMethod: response.authMethod || selectedMethod,
              codePrompt: response.codePrompt,
            })
          }
        } catch (e: any) {
          // eslint-disable-next-line no-console
          console.error(e)
          homebridge.toast.error(e.message, 'Vivint Login Failed')
        } finally {
          setLoading(false)
        }
      })
    }
  }, [onRefreshToken, loginInfo, initialAuthMethod])

  return <h4 className="text-center primary-text mb-3">Link Vivint Account</h4>
}
