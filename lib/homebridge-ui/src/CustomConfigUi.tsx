import { useCallback, useEffect, useState } from 'react'
import '@homebridge/plugin-ui-utils/ui.interface'
import TokenForm, { AuthMethod } from './TokenForm'
const { homebridge } = window

function getConfigs() {
  return homebridge.getPluginConfig()
}

export default function CustomConfigUi() {
  const [showTokenForm, setShowTokenForm] = useState(false)
  const [initialAuthMethod, setInitialAuthMethod] =
    useState<AuthMethod>('legacy')

  useEffect(() => {
    if (showTokenForm) {
      homebridge.hideSchemaForm()
    } else {
      homebridge.showSchemaForm()
    }
  }, [showTokenForm])

  useEffect(() => {
    getConfigs().then((configs) => {
      const needToken = !configs[0]?.refreshToken
      setInitialAuthMethod(
        configs[0]?.authMethod === 'oauth' ? 'oauth' : 'legacy'
      )
      setShowTokenForm(needToken)
    })
  }, [])

  const onRefreshToken = useCallback(
    async (refreshToken: string, authMethod: AuthMethod) => {
      const [config, ...otherConfigs] = await getConfigs()
      await homebridge.updatePluginConfig([
        { ...config, authMethod, refreshToken },
        ...otherConfigs,
      ])
      setInitialAuthMethod(authMethod)
      homebridge.toast.success(
        'Refresh Token Updated',
        'Vivint Login Successful'
      )
      setShowTokenForm(false)
    },
    []
  )

  async function openTokenForm() {
    const configs = await getConfigs()
    setInitialAuthMethod(
      configs[0]?.authMethod === 'oauth' ? 'oauth' : 'legacy'
    )
    setShowTokenForm(true)
  }

  return showTokenForm ? (
    <TokenForm
      initialAuthMethod={initialAuthMethod}
      onRefreshToken={onRefreshToken}
    ></TokenForm>
  ) : (
    <button className="btn btn-link m-0 p-0" onClick={openTokenForm}>
      <i className="fa fa-redo mr-2"></i>
      Generate New Refresh Token
    </button>
  )
}
