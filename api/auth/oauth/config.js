export default function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const googleConfigured = Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
  const githubConfigured = Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);

  res.setHeader('Content-Type', 'application/json');
  res.status(200).json({
    googleConfigured,
    githubConfigured,
    googleClientId: googleConfigured ? process.env.GOOGLE_CLIENT_ID : null,
    githubClientId: githubConfigured ? process.env.GITHUB_CLIENT_ID : null,
  });
}
