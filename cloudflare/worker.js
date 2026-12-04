export default {
  async email(message, env, ctx) {
    const raw = await new Response(message.raw).arrayBuffer();
    const res = await fetch("https://mail-in.firebx.online/mail", {
      method: "POST",
      headers: { "X-Secret": env.SECRET, "X-Mail-From": message.from },
      body: raw,
    });
    if (!res.ok) throw new Error("Pi returned " + res.status);
  },
};
