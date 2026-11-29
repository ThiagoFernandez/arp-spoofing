# ARP Spoofer — MITM bidireccional con restauración

Herramienta educativa de **ARP cache poisoning** escrita en Python + Scapy.
Envenena las tablas ARP de una víctima y su gateway para interponerse en el
tráfico (Man-in-the-Middle), y **restaura** las tablas al terminar.

Forma parte de mi roadmap de aprendizaje en ciberseguridad (lab de ataques y
defensa de Capa 2). El objetivo es *entender* el ataque para después construir
su detección (DAI del lado del host → ver el detector ARP del mismo lab).

---

## ⚠️ Aviso legal

Este software es **exclusivamente para fines educativos** y para usarse en
**redes propias o con autorización explícita por escrito** (un laboratorio
aislado, un entorno de pentesting contratado, un CTF). Interceptar tráfico de
redes ajenas es **ilegal** en la mayoría de las jurisdicciones. El autor no se
responsabiliza por el mal uso. Si no tenés permiso, no lo corras.

---

## Qué hace

- Envenena de forma **bidireccional**: asocia **tu MAC** con la IP del gateway
  (en la caché de la víctima) y con la IP de la víctima (en la caché del
  gateway).
- **Dos modos de envenenamiento** (`-m`):
  - **Modo 1 — `who-has` (por defecto):** envenena con **ARP request (op=1)**.
    Un request ya carga el par `psrc`/`hwsrc` del emisor, así que la víctima lo
    cachea **sin que haga falta mandar ningún reply**. Esto se le escapa a un
    detector que solo vigila los `is-at` (op=2).
  - **Modo 2 — `is-at`:** el clásico, envenena con ARP reply (op=2) falso.
- El reenvío del tráfico lo hace el **kernel** (`ip_forward=1`), no el script:
  la víctima no nota corte de conexión.
- **Autodetecta tu MAC** a partir de la interfaz (`-i`): ya no hay nada
  hardcodeado.
- **Resuelve solo** la MAC de la víctima y del gateway con un `who-has` previo;
  solo las pasás a mano (`-mv`/`-mg`) si querés saltearte esa resolución.
- Al cortar (Ctrl+C o fin de `--duration`), **restaura** ambas tablas mandando
  los mapas IP↔MAC verdaderos varias veces, para dejar la red como estaba.
- Valida que las IPs sean privadas (RFC1918), que las MACs tengan formato
  correcto y que víctima y gateway estén en la **misma subred**.

## Cómo funciona (en una línea)

ARP no autentica nada: un host cree en el último par IP↔MAC que recibe (venga en
un reply **o en un request**). El ataque explota eso para que la víctima crea
que *la IP del gateway está en tu MAC*. La IP nunca se toca; la mentira es la
**MAC**.

## Requisitos

- Python 3
- [Scapy](https://scapy.net/) → `pip install scapy` (o el paquete del sistema,
  ej. `python-scapy` en Arch/CachyOS)
- Privilegios de **root** (abre un socket crudo de capa 2)
- Forwarding del kernel activado en la máquina atacante:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

## Uso

```bash
# Mínimo: las MACs se resuelven solas, modo who-has por defecto
sudo python3 main.py -i eth0 -iv 10.10.10.112/24 -ig 10.10.10.1/24

# Con MACs a mano y modo is-at clásico, 3 segundos
sudo python3 main.py -i eth0 \
  -iv 10.10.10.112/24 -mv 52:54:00:25:a8:30 \
  -ig 10.10.10.1/24   -mg 52:54:00:38:93:7c \
  -m 2 -d 3
```

### Argumentos

| Flag  | Largo        | Descripción | Default |
|-------|--------------|-------------|---------|
| `-i`  | `--iface`    | Interfaz de red a usar | *(requerido)* |
| `-iv` | `--ivictima` | IP de la víctima en formato `x.x.x.x/máscara` | *(requerido)* |
| `-mv` | `--mvictima` | MAC de la víctima | *auto (who-has)* |
| `-ig` | `--igateway` | IP del gateway en formato `x.x.x.x/máscara` | *(requerido)* |
| `-mg` | `--mgateway` | MAC del gateway | *auto (who-has)* |
| `-r`  | `--rate`     | Paquetes por segundo | `10` |
| `-d`  | `--duration` | Duración en segundos (`0` = infinito hasta Ctrl+C) | `0` |
| `-m`  | `--mode`     | `1` = who-has (op=1) · `2` = is-at (op=2) | `1` |

## Verificar el MITM

Con el ataque corriendo:

```bash
# En la víctima: la MAC del gateway debería ser la del atacante
ip neigh        # (o arp -a)

# En el atacante: el tráfico víctima↔gateway pasa por vos
sudo tcpdump -i eth0 icmp
```

Cada paquete ICMP aparece **dos veces** en el atacante: una al llegar y otra al
reenviarlo el kernel. Esa duplicación es la firma del relay funcionando.

En modo 1, un `sudo tcpdump -e arp` en la víctima muestra **solo `who-has`,
cero `is-at`** — y aun así la caché se envenena: esa es la gracia del modo.

Al cortar con Ctrl+C, `ip neigh` en la víctima vuelve a mostrar la MAC real del
gateway **sin intervención manual** (restauración automática).

## Limitaciones y mejoras pendientes

- `get_mac_by_ip` asume que el target **responde**: si está caído o filtrado, la
  lista de respuestas viene vacía (pendiente: devolver un error claro en vez de
  romper).
- No recalcula nada si la red cambia en caliente.
- Pensado para IPv4 y redes privadas; no cubre IPv6 (NDP spoofing es otro tema).
