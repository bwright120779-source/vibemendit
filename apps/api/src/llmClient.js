function getLlmConfig() {
  return {
    apiKey: process.env.OPENROUTER_API_KEY,
    model: process.env.OPENROUTER_MODEL || 'openai/gpt-4o-mini',
    url: process.env.OPENROUTER_URL || 'https://openrouter.ai/api/v1/chat/completions'
  };
}

function createLlmClient({ config = getLlmConfig(), fetchImpl = fetch } = {}) {
  return {
    async generateFix(input) {
      if (!config.apiKey) throw new Error('OPENROUTER_API_KEY is not configured');
      const response = await fetchImpl(config.url, {
        method: 'POST',
        headers: { authorization: `Bearer ${config.apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          model: config.model,
          temperature: 0,
          messages: [{
            role: 'user',
            content: [
              'You are VibeMend. Return JSON with fixedCodeRegion and changelogLine.',
              'Change only the supplied code region. Use concrete plain language and do not invent unrelated changes.',
              JSON.stringify(input)
            ].join('\n')
          }]
        })
      });
      if (!response.ok) throw new Error(`OpenRouter request failed with HTTP ${response.status}`);
      const payload = await response.json();
      const content = payload.choices?.[0]?.message?.content;
      if (!content) throw new Error('OpenRouter returned no message content');
      const parsed = JSON.parse(content.replace(/^```json\s*|\s*```$/g, '').trim());
      if (!parsed.fixedCodeRegion || !parsed.changelogLine) throw new Error('LLM response must include fixedCodeRegion and changelogLine');
      return parsed;
    }
  };
}

module.exports = { createLlmClient, getLlmConfig };