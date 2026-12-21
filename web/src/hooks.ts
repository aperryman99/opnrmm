import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'

// usePoll fetches a GET endpoint and refreshes it every `ms` milliseconds
// while the tab is visible.
export function usePoll<T>(path: string | null, ms = 5000) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const pathRef = useRef(path)
  pathRef.current = path

  const load = useCallback(async () => {
    const p = pathRef.current
    if (!p) return
    try {
      const d = await api.get<T>(p)
      if (pathRef.current === p) { setData(d); setError(null) }
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    setLoading(true)
    load()
    if (!ms) return
    const t = setInterval(() => { if (!document.hidden) load() }, ms)
    return () => clearInterval(t)
  }, [path, ms, load])

  return { data, error, loading, reload: load, setData }
}
