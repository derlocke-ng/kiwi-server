# Your own AI

The app **Local AI** answers your questions on your own machine. What you type never leaves your network. It also works as the engine for tools
such as OpenCode.

## Requirements

| You have | It runs |
|---|---|
| a PC with a big graphics card (AMD Radeon RX 6000 or newer, or NVIDIA) | Unsloth Studio, with large models |
| a small PC without one | llama.cpp with a small chat page, and small models. Slower, but it works |

## Set it up

1. On the [control page](control.md), open the machine, then **Settings**, and tick **Local AI**.
2. Choose the *Engine* and, for Studio, your *Graphics card*.
3. Under *Listen on*, choose your home, the VPN, or both. It is never open to the Internet.
4. Save, and press **Apply**. Then open `https://ai.<machine>.<domain>`.

The name and password for Studio are under **Services**, **Logins…**. llama.cpp asks for an API key instead.

Studio starts without a model. Load one on its page, or with a command:

```bash
kiwi-server ai load desk
```

## Use it for programming

On your Linux computer, this sets up OpenCode with your own AI and leaves your other OpenCode settings alone:

```bash
kiwi-server ai connect desk --apply
```

## A PC that is not always on

Set the machine to *on demand*. Then nobody is told that it is off, and **Power on** on its page starts it.

## More

Choosing and comparing models, and every setting: [A local AI in detail](roles-reference.md#a-local-ai).
