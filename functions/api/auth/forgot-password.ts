import type { PagesFunction } from '@cloudflare/workers-types'
import type { Env } from '../../lib/types'
import { json } from '../../lib/auth'

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const { email } = await request.json() as { email: string }
    if (!email) return json({ error: 'Email é obrigatório' }, 400)

    const user = await env.DB.prepare('SELECT id, name FROM users WHERE email = ?')
      .bind(email.toLowerCase().trim()).first<{ id: string; name: string }>()

    // Sempre retorna sucesso para não revelar se email existe
    if (!user) return json({ success: true })

    const token = crypto.randomUUID().replace(/-/g, '')
    const expires = new Date(Date.now() + 60 * 60 * 1000).toISOString() // 1 hora

    await env.DB.prepare(
      'UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?'
    ).bind(token, expires, user.id).run()

    const whatsapp = env.ADMIN_WHATSAPP
    const msg = encodeURIComponent(
      `🔐 *Recuperação de Senha — UP7 Relatórios*\n\n` +
      `Olá! Recebi uma solicitação de recuperação de senha para o email *${email}*.\n\n` +
      `Seu token de recuperação:\n*${token}*\n\n` +
      `Acesse o sistema e use esse token na tela de redefinição de senha.\n` +
      `_Válido por 1 hora._`
    )
    const waLink = `https://wa.me/${whatsapp}?text=${msg}`

    return json({ success: true, waLink })
  } catch (e) {
    return json({ error: String(e) }, 500)
  }
}
