---
name: ai-features
description: Reviewing code that uses language models, retrieval and agent tools
agents: [security, threat_modeling, verification]
app_types: [ai_agent]
---
- Follow the text. Whatever a user, web page, document, mail or tool result contributes can try to give the model orders.
- A sentence in the prompt that forbids something is not a control. The control is the code that checks what the model asks for.
- Model output is input. Before it reaches a shell, SQL, a file path, a URL or a page, it needs the same handling as user text.
- Tools: act with the user's rights and not the service's, accept narrow arguments, and ask a person before anything that
  sends, pays or deletes.
- Retrieval must filter by the reader's permissions before the search, not ask the model to keep quiet about results.
- Limit steps, tokens and money per task, or one request can loop for ever.
- Check what is logged and sent to the provider: keys, personal data, other customers' records.
- A fixed prompt with no outside text and no tools is low risk. Say so and do not report it.
