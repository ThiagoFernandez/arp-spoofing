# ARP Spoofer — MITM bidireccional con restauración

Herramienta educativa de **ARP cache poisoning** escrita en Python + Scapy.
Envenena las tablas ARP de una víctima y su gateway para interponerse en el
tráfico (Man-in-the-Middle), y **restaura** las tablas al terminar.

Soporta **dos modos de envenenamiento**: por ARP reply (`is-at`, el clásico) y
por ARP request (`who-has`). Ver [Dos modos](#dos-modos-de-envenenamiento).

Forma parte de mi roadmap de aprendizaje en ciberseguridad (lab de ataques y
defensa de Capa 2). El objetivo es *entender* el ataque para después construir
su detección (DAI del lado del host).

---

## ⚠️ Aviso legal

Este software es **exclusivamente para fines educativos** y para usarse en
**redes propias o con autorización explícita por escrito** (un laboratorio
aislado, un entorno de pentesting contratado, un CTF). Interceptar tráfico de
redes ajenas es **ilegal** en la mayoría de las jurisdicciones. El autor no se
responsabiliza por el mal uso. Si no tenés permiso, no lo corras.

---

## Qué hace

- Asocia **tu MAC** con la IP del gateway (en la caché de la víctima) y con la
  IP de la víctima (en la caché del gateway) → envenenamiento **bidireccional**.
- Lo hace con uno de dos tipos de paquete, elegible con `--mode` (ver abajo).
- El reenvío del tráfico lo hace el **kernel** (`ip_forward=1`), no el script:
  la víctima no nota corte de conexión.
- Al cortar (Ctrl+C o fin de `--duration`), **restaura** ambas tablas mandando
  los mapas IP↔MAC verdaderos varias veces, para dejar la red como estaba.
- Valida que las IPs sean privadas (RFC1918), que las MACs tengan formato
  correcto y que víctima y gateway estén en la **misma subred**.

## Cómo funciona (en una línea)

ARP no autentica nada: un host cachea el par IP↔MAC de cualquier mensaje ARP que
recibe. El ataque explota eso para que la víctima crea que *la IP del gateway
está en tu MAC*. La IP nunca se toca; la mentira es la **MAC**.

## Dos modos de envenenamiento

El par envenenador (`psrc` = IP suplantada, `hwsrc` = tu MAC) viaja igual en los
dos tipos de paquete. La diferencia es qué tipo de mensaje ARP lo lleva:

| `--mode` | Paquete | Cómo se ve en la red | Nota |
|---|---|---|---|
| `2` | **ARP reply** (`is-at`, `op=2`) | una respuesta no solicitada | El clásico. Fácil de detectar: casi nadie manda replies sin que se los pidan |
| `1` | **ARP request** (`who-has`, `op=1`) | una pregunta normal | **Por defecto.** Más sigiloso: un detector que solo vigila `is-at` no lo ve |

**La clave del modo who-has:** un ARP request *también* carga el par del emisor
(`psrc`/`hwsrc`), porque para que alguien te conteste tiene que saber quién sos.
Cualquier host que recibe el request cachea ese par **aunque nunca mande un
`is-at`**. Entonces un simple "¿quién tiene la IP de la víctima? — avisá al
gateway (que está en mi MAC)" ya envenena, disfrazado de tráfico común.

### Verificado en el lab (lab KVM, víctima Debian 13)

Corriendo el modo 1 contra la víctima, mirando su caché con `ip neigh`:

```
ANTES:  10.10.10.1 → 52:54:00:38:93:7c   (gateway real)
ataque: 10.10.10.1 → <MAC del atacante>  ← envenenado
corte:  10.10.10.1 → 52:54:00:38:93:7c   (restaurado solo)
```

`tcpdump -e arp` en la víctima durante el ataque muestra **solo** `Request
who-has ... tell <ip suplantada>`, ni un solo `is-at`. Con el gateway real vivo,
la entrada oscila entre la MAC falsa y la real (la víctima lo resondea cuando la
entrada pasa a DELAY); por eso el ataque se manda en loop (`--rate`).

## Requisitos

- Python 3
- [Scapy](https://scapy.net/) → `pip install scapy`
- Privilegios de **root** (abre un socket crudo de capa 2)
- Forwarding del kernel activado en la máquina atacante:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

## Uso

```bash
sudo python3 main.py \
  -i eth0 \
  -iv 10.10.10.112/24 -mv 52:54:00:25:a8:30 \
  -ig 10.10.10.1/24   -mg 52:54:00:38:93:7c \
  -m 1 -r 10
```

### Argumentos

| Flag | Largo | Descripción | Default |
|------|-------|-------------|---------|
| `-i`  | `--iface`    | Interfaz de red a usar | *(requerido)* |
| `-iv` | `--ivictima` | IP de la víctima en formato `x.x.x.x/máscara` | *(requerido)* |
| `-mv` | `--mvictima` | MAC de la víctima | *(requerido)* |
| `-ig` | `--igateway` | IP del gateway en formato `x.x.x.x/máscara` | *(requerido)* |
| `-mg` | `--mgateway` | MAC del gateway | *(requerido)* |
| `-m`  | `--mode`     | `1` = who-has (request) · `2` = is-at (reply) | `1` |
| `-r`  | `--rate`     | Paquetes por segundo | `10` |
| `-d`  | `--duration` | Duración en segundos (`0` = infinito hasta Ctrl+C) | `0` |

## Verificar el ataque

Con el ataque corriendo, en la **víctima**:

```bash
ip neigh show <ip del gateway>   # la MAC del gateway debería ser la tuya
# (o 'arp -a' en sistemas más viejos)
```

Para ver que el MITM reenvía de verdad, en el **atacante**:

```bash
sudo tcpdump -i eth0 icmp
```

Cada paquete ICMP aparece **dos veces** (al llegar y al reenviarlo el kernel):
esa duplicación es la firma del relay. ⚠️ Requiere que `MI_MAC` sea la MAC real
de la interfaz atacante (ver Limitaciones); si no, la víctima manda a una MAC
inexistente y el tráfico se pierde en vez de pasar por vos.

Al cortar, la caché de la víctima vuelve a la MAC real del gateway **sin
intervención manual** (restauración automática).

## Limitaciones y mejoras pendientes

- **La MAC del atacante (`MI_MAC`) está hardcodeada** como constante. Si recreás
  las VMs del lab, cambia y hay que actualizarla a mano. Lo prolijo sería
  detectar la MAC propia de la interfaz. Las MACs de víctima y gateway sí se
  pasan por argumento (`-mv`/`-mg`).
- Los dos modos duplican el bucle de envío/restauración; solo cambia el paquete.
  Se puede unificar armando los paquetes según el modo antes del loop.
- No recalcula nada si la red cambia en caliente.
- Pensado para IPv4 y redes privadas; no cubre IPv6 (NDP spoofing es otro tema).
