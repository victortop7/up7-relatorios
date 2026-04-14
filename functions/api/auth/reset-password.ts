import type { PagesFunction } from '@cloudflare/workers-types'
import type { Env } from '../../lib/types'
import { hashPassword, createToken, json } from '../../lib/auth'

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const { token, password } = await request.json() as { token: string; password: string }

    if (!token || !password)
      return json({ error: 'Token e nova senha são obrigatórios' }, 400)
    if (password.length < 6)
      return json({ error: 'Senha deve ter pelo menos 6 caracteres' }, 400)

    const user = await env.DB.prepare(
      'SELECT * FROM users WHERE reset_token = ?'
    ).bind(token).first<{ id: string; reset_token_expires: string }>()

    if (!user) return json({ error: 'Token inválido ou expirado' }, 400)

    if (new Date(user.reset_token_expires) < new Date())
      return json({ error: 'Token expirado. Solicite uma nova recuperação.' }, 400)

    const hash = await hashPassword(password)
    await env.DB.prepare(
      'UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?'
    ).bind(hash, user.id).run()

    const fullUser = await env.DB.prepare('SELECT * FROM users WHERE id = ?')
      .bind(user.id).first<{ id: string; name: string; email: string; is_admin: number }>()

    const jwtToken = await createToken(user.id, env.JWT_SECRET)
    return json({
      token: jwtToken,
      user: {
        id: fullUser!.id,
        name: fullUser!.name,
        email: fullUser!.email,
        isAdmin: fullUser!.is_admin === 1,
      },
    })
  } catch (e) {
    return json({ error: String(e) }, 500)
  }
}
