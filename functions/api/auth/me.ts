import type { PagesFunction } from '@cloudflare/workers-types'
import type { Env } from '../../lib/types'
import { getUser, json } from '../../lib/auth'

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const user = await getUser(request, env)
    if (!user) return json({ error: 'Não autorizado' }, 401)
    return json({
      user: { id: user.id, name: user.name, email: user.email, isAdmin: user.is_admin === 1 },
    })
  } catch (e) {
    return json({ error: String(e) }, 500)
  }
}
