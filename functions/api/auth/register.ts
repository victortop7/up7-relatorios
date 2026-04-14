import type { PagesFunction } from '@cloudflare/workers-types'
import type { Env } from '../../lib/types'
import { hashPassword, createToken, json } from '../../lib/auth'

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const { name, email, password } = await request.json() as {
      name: string; email: string; password: string
    }

    if (!name || !email || !password)
      return json({ error: 'Nome, email e senha são obrigatórios' }, 400)
    if (password.length < 6)
      return json({ error: 'Senha deve ter pelo menos 6 caracteres' }, 400)

    const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?')
      .bind(email.toLowerCase().trim()).first()
    if (existing) return json({ error: 'Este email já está cadastrado' }, 409)

    // Primeiro usuário cadastrado vira admin automaticamente
    const count = await env.DB.prepare('SELECT COUNT(*) as n FROM users').first<{ n: number }>()
    const isAdmin = (count?.n ?? 0) === 0 ? 1 : 0

    const id   = crypto.randomUUID()
    const hash = await hashPassword(password)

    await env.DB.prepare(
      'INSERT INTO users (id, name, email, password_hash, is_admin) VALUES (?, ?, ?, ?, ?)'
    ).bind(id, name.trim(), email.toLowerCase().trim(), hash, isAdmin).run()

    const token = await createToken(id, env.JWT_SECRET)
    return json({
      token,
      user: { id, name: name.trim(), email: email.toLowerCase().trim(), isAdmin: isAdmin === 1 },
    })
  } catch (e) {
    return json({ error: String(e) }, 500)
  }
}
