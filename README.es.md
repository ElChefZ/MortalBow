<div align="center">

<img src="assets/banner.png" alt="MortalBow: protección contra malware para Windows, escrita en Rust puro" width="100%">

### Detecta el truco que usan los hackers para apagar tu antivirus. Gratis, código abierto, cero rastreo.

![Precio: gratis](https://img.shields.io/badge/precio-gratis-brightgreen) ![Estado: primera versión](https://img.shields.io/badge/estado-primera%20versi%C3%B3n-orange) ![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue) ![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0b3a52) ![Rust](https://img.shields.io/badge/Rust-100%25-b7410e) ![Sin telemetría](https://img.shields.io/badge/telemetr%C3%ADa-ninguna-2ea44f)

<a href="https://github.com/ElChefZ/MortalBow/releases/latest/download/MortalBow-Setup.exe"><img src="https://img.shields.io/badge/Descargar%20para%20Windows-MortalBow--Setup.exe-36D9C6?style=for-the-badge&logo=windows&logoColor=white&labelColor=062A4A" alt="Descargar MortalBow para Windows" height="44"></a>

<sub>Windows 10/11 · gratis · <a href="https://github.com/ElChefZ/MortalBow/releases/latest">todas las descargas y SHA-256</a></sub>

[English](README.md) · [Português (BR)](README.pt-BR.md) · **🌐 Español**

</div>

> [!WARNING]
> **Primera versión (0.1.0).** MortalBow pasó su propia batería de pruebas y revisiones de seguridad internas, pero **todavía no** tuvo una auditoría independiente, y el instalador **todavía no** tiene firma digital. **No** sustituye a Microsoft Defender: mantén Defender activado. Se ofrece "tal cual", sin garantía (ver [LICENSE](LICENSE)).

**100% gratis y de código abierto.** Sin anuncios, sin cuenta, sin suscripción, sin telemetría. MortalBow no envía nada a ningún lado. La única conexión que puede hacer es el aviso de versión nueva, que es opcional y viene desactivado.

<p align="center">
<img src="assets/screenshots/01-home.png" alt="Pantalla de inicio de MortalBow mostrando Protegido" width="49%">
<img src="assets/screenshots/02-scan.png" alt="Resultados del análisis por prioridad, con botón para aislar los graves" width="49%">
</p>

## Qué hace

| Función | Qué significa para ti |
|---|---|
| **Análisis** | Encuentra archivos disfrazados (un `.jpg` que en realidad es un programa, `factura.pdf.exe`), malware conocido por hash, drivers vulnerables y programas sospechosos (reglas YARA). Los resultados vienen por prioridad, y **Aislar los graves** manda los peligrosos a la cuarentena con un clic |
| **Vigilancia de carpetas** | Los archivos nuevos en las carpetas que elijas (Descargas, por ejemplo) se revisan en segundos; la cuarentena automática es opcional |
| **Cuarentena** | El archivo queda encerrado y no puede ejecutarse. Se puede devolver después |
| **Escudo de drivers** | Frena el truco de "traer un driver vulnerable" para apagar el antivirus (BYOVD, como la herramienta *Blackout*): lista con más de 4.100 drivers malos conocidos, aviso cuando aparece un servicio de driver nuevo fuera de las carpetas del sistema y corte opcional de la red si el antivirus cae justo después |
| **Firewall por aplicación** | Modo *libre* (todo sale, menos lo bloqueado) o *restringido* (nada sale, menos lo permitido). Reglas por programa y por IP. Usa la plataforma de filtrado de Windows, sin driver, y las reglas siguen valiendo con MortalBow detenido |
| **Listas de bloqueo** | Listas listas para activar y desactivar: telemetría de Windows (WindowsSpyBlocker) e IP maliciosas presentes en 5 o más listas públicas (IPsum) |
| **Modo Wi-Fi público** | Rechaza toda conexión entrante y ping, para cafés, hoteles y aeropuertos |
| **Cortar internet** | Un botón aísla el equipo si crees que alguien está entrando |
| **Avisos de comportamiento** | Avisa de técnicas de ataque cuando empiezan: un documento abriendo PowerShell, comandos ocultos, borrado de copias de seguridad (ransomware), apagar Defender, minería de criptomonedas |
| **Anti-ransomware** | Archivos señuelo en las carpetas que protejas y alerta cuando muchos archivos cambian en segundos. Puede cortar la red por sí solo |
| **Cámara y micrófono** | Te avisa cuando un programa fuera de tu lista los usa, con historial |
| **Anti fuerza bruta** | Bloquea la IP que falla el inicio de sesión muchas veces (RDP y otros); el bloqueo se duplica cada vez que vuelve |
| **Windows Defender en el historial** | Lo que Defender detecta aparece también en MortalBow, en lenguaje sencillo |
| **Auditorías** | Nota de seguridad de la configuración de Windows con botón **Corregir todo**, contraseñas y claves guardadas en texto plano, extensiones del navegador que leen todos los sitios o vinieron de fuera de la tienda (con un botón que abre la página correcta del navegador) y qué DNS usan de verdad Windows y cada navegador |
| **Aviso de versión nueva** | Opcional y desactivado por defecto. Una vez al día pregunta a GitHub el número de la última versión y muestra un aviso con el enlace a la página de la versión. No envía nada de tu equipo y nunca descarga ni instala por sí solo |
| **Copiar o guardar resultados** | Todo resultado se puede copiar o guardar en un archivo de texto |
| **Hecho para todos** | Una pregunta en la pantalla de inicio: *¿estoy protegido?* Verde, amarillo o rojo, siempre con texto y con el botón que lo resuelve. Lo técnico vive en **Avanzado** |
| **A tu gusto** | 10 temas de color, un fondo que se mueve despacio, 5 idiomas (English, Português, Español, Français, Deutsch) siguiendo a Windows, y sigue funcionando en la bandeja cuando cierras la ventana |

<p align="center">
<img src="assets/screenshots/07-themes-and-languages.png" alt="Cinco temas de color y la interfaz en alemán" width="100%">
</p>

<details>
<summary><b>Más capturas</b></summary>

<p align="center">
<img src="assets/screenshots/03-protections.png" alt="Pantalla Protecciones con interruptores" width="49%">
<img src="assets/screenshots/04-history.png" alt="Historial con una detección de Windows Defender" width="49%">
<img src="assets/screenshots/05-audits.png" alt="Auditorías: drivers, Windows, contraseñas, cámara, extensiones y DNS" width="49%">
<img src="assets/screenshots/06-appearance.png" alt="Apariencia: temas, fondo animado e idioma" width="49%">
</p>

Las capturas usan datos inventados.
</details>

## Descargar e instalar

1. Descarga `MortalBow-Setup.exe` en la página de [Releases](../../releases).
2. Compáralo con `SHA256SUMS.txt` de la misma release:
   ```powershell
   Get-FileHash .\MortalBow-Setup.exe -Algorithm SHA256
   ```
3. Ábrelo y haz clic en **Instalar**. Pide permisos de administrador, activa la protección y agrega **MortalBow** al menú Inicio.

El instalador **todavía no** tiene firma digital, así que SmartScreen puede avisar: *Más información → Ejecutar de todas formas*.

Para quitarlo: **Configuración → Aplicaciones → Aplicaciones instaladas → MortalBow → Desinstalar**.

## Límites que debes conocer

- **Sin driver de kernel propio.** No puede frenar un archivo *antes* de que se abra (el análisis llega segundos después), ni pausar una conexión para preguntarte (se bloquea, te avisa y decides para la próxima vez).
- **Un driver vulnerable ya cargado le gana a cualquier programa normal.** La defensa real es impedir que se cargue: mantén activadas la **Integridad de memoria** y la **lista de drivers vulnerables de Microsoft**. La auditoría de drivers revisa las dos.
- **No es un proceso protegido.** Un malware con administrador puede detener el servicio. Las reglas del firewall quedan y Windows reinicia el servicio, pero nada garantiza protección contra quien ya es administrador.
- **Comportamiento, ransomware y cámara son avisos, no bloqueos.** Llegan cuando la acción ya empezó. Lo que impide que el ransomware cambie tus archivos es el **Acceso controlado a carpetas** de Windows; la auditoría de Windows lo pide.
- **Sin base de firmas de antivirus.** Detecta lo que está en sus listas y reglas; el volumen lo maneja Defender.
- **El bloqueo es por IP, no por dominio.** No abre archivos comprimidos. La lista de IP maliciosas es una foto de la fecha de la versión.
- **La instalación activa la auditoría de creación de procesos de Windows, con línea de comandos.** El registro de Seguridad crece más rápido, y las líneas de comandos pueden contener contraseñas escritas en comandos. Solo los administradores leen ese registro.
- **Triturar archivos en un SSD** no garantiza que el dato viejo desaparezca del disco.

## Línea de comandos

Todo lo que hace la app también está en `mortalbow.exe`, en `C:\Program Files\MortalBow`:

```
mortalbow status
mortalbow scan C:\Users\tu\Downloads
mortalbow drivers
mortalbow harden --fix
mortalbow extensions
mortalbow dns
mortalbow fw modo restrito
mortalbow fw permitir "C:\Program Files\App\app.exe"
mortalbow fw zona ativar ips-maliciosos
mortalbow isolate on
mortalbow protect add C:\Users\tu\Documents
```

`mortalbow help` lista todos los comandos. Los que cambian la protección necesitan una terminal de administrador. Los mensajes de la línea de comandos salen en inglés y algunos argumentos siguen en portugués (`livre`/`restrito`, `permitir`/`bloquear`, `ativar`/`desativar`).

Vienen desactivadas y vale la pena activarlas tras unos días de uso:
`set quarentena_automatica sim` · `set desativar_driver_suspeito sim` · `set isolamento_automatico sim`

Los datos están en `C:\ProgramData\MortalBow`, donde solo escribe un administrador.

## Cómo está hecho

- **Rust puro**, interfaz incluida ([egui](https://github.com/emilk/egui)). Cinco crates: `mb-core` (toda la lógica, `#![forbid(unsafe_code)]`), `mb-win` (la única con `unsafe`: llamadas pequeñas y comentadas a la API de Windows), `mb-cli` (`mortalbow.exe`: comandos y servicio), `mb-ui` (`mortalbow-ui.exe`) y `mb-setup` (el instalador).
- **La interfaz corre sin privilegios y solo lee.** Todo cambio pasa por `mortalbow.exe` elevado: quien lo autoriza es el aviso de UAC de Windows.
- **Sin telemetría.** El servicio nunca usa la red. La interfaz solo se conecta si activas el aviso de versión nueva: una petición HTTPS al día a `api.github.com`, por la pila HTTP de Windows, con TLS 1.2 o superior y sin redirecciones. En el modo restringido del firewall, permite `mortalbow-ui.exe` para que el aviso funcione. Las listas solo se actualizan con firma Ed25519 válida y versión más nueva (desactivado en esta versión: todavía no hay clave de firma publicada).
- **Dependencias con versión fija** y `Cargo.lock` en el repositorio. El servicio tiene unas 240 dependencias con YARA y unas 50 sin él (`build-min.bat`).
- Ejecutables con runtime de C estático, Control Flow Guard y carga de DLL limitada a `System32`.

## Compilar

Requisitos: [Rust](https://rustup.rs) (stable) con las herramientas de compilación C++ de Visual Studio.

```bat
cargo test --workspace
build.bat               rem mortalbow.exe + mortalbow-ui.exe
build-instalador.bat    rem MortalBow-Setup.exe con los dos programas dentro
instalar.bat            rem instala desde la compilación (desinstalar.bat lo quita)
```

La compilación va a `target\`. Para usar otras carpetas, copia `local.example.bat` a `local.bat` y edítalo.

## Apoya el proyecto

MortalBow es gratis y de código abierto. Si te ayuda, una donación mantiene el desarrollo. ¡Gracias! 💛

| Moneda | Red | Dirección |
|---|---|---|
| **Bitcoin (BTC)** | Bitcoin (Native SegWit) | `bc1qnkpm79xsymwn0w6gyq7hthrhd247r9pcysqs2w` |
| **Ethereum (ETH)** | Ethereum / ERC-20 | `0xaaee7cd8a131bca4372ef14823a9dfe12f2108e3` |

Envía cada moneda solo a su propia dirección y red.

## Seguridad

¿Encontraste una vulnerabilidad? No abras un issue público; mira [SECURITY.md](SECURITY.md).

## Créditos

Hecho por [ElChefZ](https://github.com/ElChefZ). Datos de [LOLDrivers](https://github.com/magicsword-io/LOLDrivers), [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) e [IPsum](https://github.com/stamparm/ipsum); reglas con [YARA-X](https://github.com/VirusTotal/yara-x); fuente [Inter](https://github.com/rsms/inter). Lista completa: [NOTICE.md](NOTICE.md).

## Licencia

[MIT](LICENSE). Los datos y componentes de terceros mantienen sus propias licencias (ver [NOTICE.md](NOTICE.md)).
