'use client'

import { useEffect, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import { login } from '@/service/common'
import Spinner from '@/app/components/base/spinner'

class StorageMock {
  data: Record<string, string>

  constructor() {
    this.data = {} as Record<string, string>
  }

  setItem(name: string, value: string) {
    this.data[name] = value
  }

  getItem(name: string) {
    return this.data[name] || null
  }

  removeItem(name: string) {
    delete this.data[name]
  }

  clear() {
    this.data = {}
  }
}

let localStorage, sessionStorage

try {
  localStorage = globalThis.localStorage
  sessionStorage = globalThis.sessionStorage
}
catch {
  localStorage = new StorageMock()
  sessionStorage = new StorageMock()
}

Object.defineProperty(globalThis, 'localStorage', {
  value: localStorage,
})

Object.defineProperty(globalThis, 'sessionStorage', {
  value: sessionStorage,
})

const EteamsTokenHandler = ({ children }: { children: React.ReactElement }) => {
  const router = useRouter()
  const searchParams = useSearchParams()
  const [isProcessing, setIsProcessing] = useState(false)

  useEffect(() => {
    const eteamsToken = searchParams.get('eteams_token')
    if (eteamsToken) {
      setIsProcessing(true)
      // 调用新的 eteams token 登录接口
      const handleLogin = async () => {
        try {
          const response = await login({ url: '/login/fastpass', body: { eteams_token: eteamsToken } })
          if (response.result === 'success') {
            // 登录成功，存储 token 并跳转到主页
            localStorage.setItem('console_token', response.data.access_token)
            localStorage.setItem('refresh_token', response.data.refresh_token)
            router.push('/apps')
          }
          else {
            // 登录失败，跳转到登录页
            router.push('/signin')
          }
        }
        catch {
          // 出错时跳转到登录页
          router.push('/signin')
        }
        finally {
          setIsProcessing(false)
        }
      }
      handleLogin()
    }
  }, [searchParams, router])

  // 如果有 eteams_token 且正在处理，显示加载状态
  if (isProcessing) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <div className="text-center">
          <Spinner loading={true} className="mx-auto mb-4 h-8 w-8" />
          <p className="text-gray-600">正在登录中...</p>
        </div>
      </div>
    )
  }

  return children
}

const BrowserInitializer = ({
  children,
}: { children: React.ReactElement }) => {
  return (
    <EteamsTokenHandler>
      {children}
    </EteamsTokenHandler>
  )
}

export default BrowserInitializer
