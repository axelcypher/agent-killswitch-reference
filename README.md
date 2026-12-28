# Agent-Killswitch (Referenz)

Kopie des „Killswitch“ aus einem privaten Homelab, als **Referenz zum Nachbauen**. Nicht direkt lauffähig:
Hostnamen, IP-Adressen und Geräte sind Platzhalter (`example.lan`, `192.0.2.x`), Secrets fehlen, und der
Code erwartet eine passende Umgebung (Docker Compose, agentgateway, HashiCorp Vault, Traefik mit authentik).

## Worum es geht

Ein KI-Agent (z. B. Claude) bekommt seine Werkzeuge über MCP-Server (Proxmox, Kubernetes, SSH …). Viele
dieser Werkzeuge können etwas kaputt machen (VM löschen, Dienst stoppen). Statt jeden einzelnen Aufruf
bestätigen zu lassen, gilt hier:

- **Standard ist lesen.** Der Agent darf jederzeit alles ansehen, aber nichts ändern.
- **Der Admin gibt Schreiben zeitlich begrenzt frei** (30 min, 2 h, 8 h, 12 h), je Bereich („Toolset“, z. B.
  nur Proxmox) oder je Gerät (root per SSH, höchstens 8 h). Danach fällt alles von selbst auf
  seinen Grundzustand zurück: lesen, bei einzelnen Geräten aus.
- **Der Agent kann sich nichts selbst freigeben.** Der Schalter ist eine eigene Weboberfläche hinter einem
  Login, die der Agent nicht erreicht. Er darf nur einen Link schicken („bitte Proxmox 30 min schreiben, weil …“),
  freigeben muss der Admin selbst per Knopf.
- Durchgesetzt wird das **im Gateway**, nicht im Agenten: Ein gesperrter Aufruf kommt gar nicht beim
  MCP-Server an. Die Zeitgrenze steht in der Regel selbst, das Gateway sperrt also auch dann pünktlich, wenn der
  Schalter ausfällt.

## Wie die Teile zusammenhängen

| Teil | Datei(en) | Aufgabe |
| --- | --- | --- |
| Gateway | `config/agentgateway.yaml` | [agentgateway](https://agentgateway.dev): ein MCP-Endpunkt für alle MCP-Server. Der Agent spricht nur mit ihm. Diese Datei ist die Vorlage ohne Sperrregeln. |
| Schalter | `src/agent-switch/` | Weboberfläche (deutsch) mit den Schaltern. Liest die Vorlage, hängt `mcpAuthorization`-Regeln (CEL) je Werkzeug und Freigabe an und schreibt die fertige Gateway-Konfiguration; das Gateway lädt sie selbst neu. Dazu Protokoll, Freigabe per Link (`grant.py`), Homepage-Kachel. |
| Werkzeug-Klassen | `config/agent-switch/toolsets.yaml` | Welche Werkzeuge lesen, schreiben oder „ausführen“ sind (feste Einträge, MCP-Annotation `readOnlyHint`, Namensmuster wie `get_`/`list_`, sonst schreiben). Welche Bereiche geschaltet werden, welche immer offen oder nur lesend sind. |
| Geräte | `config/agent-switch/devices.json` | Beispielgeräte für SSH mit Standardstufe (aus/lesen). |
| SSH-Server | `src/ssh-mcp/` | Eigener MCP-Server für SSH. Lesen als Benutzer `agent` mit Lesezertifikat, root nur mit einem kurzlebigen Zertifikat, das agent-switch für freigegebene Geräte ausstellt. |
| Vault | `vault/` | Policies der beiden AppRoles (SSH-Zertifikate signieren, Kubernetes-Token holen) und die Env-Vorlage für den Vault-Agent. Pfade sind Beispiele. |
| Compose | `compose.example.yaml` | Auszug: Gateway, ein Beispiel-Backend (Proxmox-MCP), agent-switch, ssh-mcp, gemeinsame Volumes. |

Ablauf in Kurzform: Admin schaltet „Proxmox: schreiben, 30 min“ → agent-switch schreibt neue Regeln in die
Gateway-Konfiguration → Gateway lässt `proxmox_delete_vm` bis zum Ende der Zeit durch → danach wieder nur noch
Lesewerkzeuge. Für Kubernetes tauscht agent-switch zusätzlich die kubeconfig gegen ein Token mit Schreibrechten,
für SSH stellt es ein root-Zertifikat aus.

## Zum Nachbauen

- Für den Anfang reicht das Prinzip: Gateway vor die MCP-Server, Regeln je Werkzeug, Standard lesen,
  Freigaben mit Ablaufzeit. Kubernetes, SSH und Vault sind Ausbaustufen.
- Der MCP-Server muss für den Agenten **nur über das Gateway** erreichbar sein, sonst lässt sich die Sperre umgehen.
- Die Oberfläche muss hinter einem Login liegen, den nur der Admin hat. Hier prüft agent-switch, dass die
  Anfrage vom Reverse-Proxy kommt und der authentik-Benutzer in `AS_USERS` steht.
- Tests: in `src/agent-switch` bzw. `src/ssh-mcp` `pip install -r requirements.txt -r requirements-dev.txt` und `pytest`.
  Details stehen in den READMEs der beiden Ordner (englisch).

Stand: Dezember 2026 (agent-switch 0.2.3, ssh-mcp 0.1.4). Keine Pflege, keine Releases.
