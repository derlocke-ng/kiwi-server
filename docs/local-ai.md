# Your own AI

The app **Local AI** answers your questions on your own machine. If you enable *Studio's own tools*, Studio can search the web and run code in its container. It also works as the engine for tools
such as OpenCode.

## Requirements

| You have | It runs |
|---|---|
| a PC with a big graphics card (AMD Radeon RX 6000 or newer, or NVIDIA) | Unsloth Studio, with large models |
| a small PC without one | llama.cpp with a small chat page, and small models. Slower, but it works |

## Set it up

1. On the [control page](control.md), open the machine, then **Settings**, and tick **Local AI**.
2. Choose the *Engine* and *Graphics card*. For llama.cpp, enter at least one model under *Models* and choose `none` for a CPU alone.
3. Under *Listen on*, choose `vpn`, `lan` or both. For `lan`, set a static IP address with its prefix on the machine.
4. Save, and press **Apply**. Then open `https://ai.<machine>.<domain>`.

On the machine's **Services** tab, **Logins** shows the Studio login or the llama.cpp API key.

Studio starts without a model. Load one on its page. To use the commands below, first create a key in Studio under **Settings → API**
and enter it under *Studio's API key* in the machine's **Settings**.

```bash
kiwi-server ai load desk
```

## Use it for programming

On your Linux computer, this sets up OpenCode with your own AI and leaves your other OpenCode settings alone:

```bash
kiwi-server ai connect desk --apply
```

## A PC that is not always on

Set `on_demand: true` for the machine in the fleet file to suppress alerts while it is off.
For **Power on**, enable **Wake-on-LAN** under **Settings → LAN** and in the firmware. Another machine on the same LAN sends the signal.

## More

Choosing and comparing models, and every setting: [A local AI in detail](roles-reference.md#a-local-ai).
