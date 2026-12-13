<div align="center">

<img src="assets/banner.png" alt="MortalBow: proteção contra malware para Windows, escrita em Rust puro" width="100%">

### Pega o truque que hackers usam para desligar seu antivírus. Grátis, código aberto, nenhum rastreamento.

![Preço: grátis](https://img.shields.io/badge/pre%C3%A7o-gr%C3%A1tis-brightgreen) ![Status: primeira versão](https://img.shields.io/badge/status-primeira%20vers%C3%A3o-orange) ![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue) ![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0b3a52) ![Rust](https://img.shields.io/badge/Rust-100%25-b7410e) ![Sem telemetria](https://img.shields.io/badge/telemetria-nenhuma-2ea44f)

<a href="https://github.com/ElChefZ/MortalBow/releases/latest/download/MortalBow-Setup.exe"><img src="https://img.shields.io/badge/Baixar%20para%20Windows-MortalBow--Setup.exe-36D9C6?style=for-the-badge&logo=windows&logoColor=white&labelColor=062A4A" alt="Baixar o MortalBow para Windows" height="44"></a>

<sub>Windows 10/11 · grátis · <a href="https://github.com/ElChefZ/MortalBow/releases/latest">todos os downloads e SHA-256</a></sub>

[English](README.md) · **🌐 Português (BR)** · [Español](README.es.md)

</div>

> [!WARNING]
> **Primeira versão (0.1.0).** O MortalBow passou na própria bateria de testes e em revisões de segurança internas, mas **ainda não** teve auditoria independente, e o instalador **ainda não** tem assinatura digital. Ele **não** substitui o Microsoft Defender: mantenha o Defender ligado. É fornecido "no estado em que se encontra", sem garantia (veja a [LICENSE](LICENSE)).

**100% gratuito e de código aberto.** Sem anúncios, sem conta, sem assinatura, sem telemetria. O MortalBow não envia nada para lugar nenhum. A única conexão que ele pode fazer é o aviso de versão nova, que é opcional e vem desligado.

<p align="center">
<img src="assets/screenshots/01-home.png" alt="Tela inicial do MortalBow mostrando Protegido" width="49%">
<img src="assets/screenshots/02-scan.png" alt="Resultado da verificação por prioridade, com botão para prender os graves" width="49%">
</p>

## O que faz

| Recurso | O que significa para você |
|---|---|
| **Verificação** | Acha arquivos disfarçados (um `.jpg` que na verdade é programa, `fatura.pdf.exe`), malware conhecido pelo hash, drivers vulneráveis e programas suspeitos (regras YARA). O resultado vem por prioridade, e **Prender os graves** manda os perigosos para a quarentena com um clique |
| **Vigia de pastas** | Arquivos novos nas pastas que você escolher (Downloads, por exemplo) são verificados em segundos; a quarentena automática é opcional |
| **Quarentena** | O arquivo fica preso e não consegue rodar. Dá para devolver depois |
| **Escudo de drivers** | Barra o truque de "trazer um driver vulnerável" para desligar o antivírus (BYOVD, como a ferramenta *Blackout*): lista com mais de 4.100 drivers ruins conhecidos, aviso quando aparece um serviço de driver novo fora das pastas do sistema e corte opcional da rede se o antivírus cair logo depois |
| **Firewall por aplicativo** | Modo *livre* (tudo sai, menos o bloqueado) ou *restrito* (nada sai, menos o permitido). Regras por programa e por IP. Usa a plataforma de filtragem do Windows, sem driver, e as regras continuam valendo com o MortalBow parado |
| **Listas de bloqueio** | Listas prontas que você liga e desliga: telemetria do Windows (WindowsSpyBlocker) e IPs maliciosos presentes em 5 ou mais listas públicas (IPsum) |
| **Modo Wi-Fi público** | Recusa toda conexão de entrada e ping, para cafés, hotéis e aeroportos |
| **Cortar a internet** | Um botão isola o computador se você achar que alguém está invadindo |
| **Avisos de comportamento** | Avisa de técnicas de ataque quando começam: documento abrindo o PowerShell, comando escondido, apagar cópias de segurança (ransomware), desligar o Defender, mineração de criptomoeda |
| **Anti-ransomware** | Arquivos-isca nas pastas que você proteger e alerta quando muitos arquivos mudam em segundos. Pode cortar a rede sozinho |
| **Câmera e microfone** | Avisa quando um programa fora da sua lista usa um deles, com histórico |
| **Anti força-bruta** | Bane o IP que erra o logon várias vezes (RDP e outros); o banimento dobra a cada reincidência |
| **Windows Defender no histórico** | O que o Defender detecta aparece também no MortalBow, em linguagem simples |
| **Auditorias** | Nota de segurança das configurações do Windows com botão **Corrigir tudo**, senhas e chaves guardadas em texto puro, extensões de navegador que leem todos os sites ou vieram de fora da loja (com botão que abre a página certa do navegador) e qual DNS o Windows e cada navegador usam de verdade |
| **Aviso de versão nova** | Opcional e desligado por padrão. Uma vez por dia pergunta ao GitHub o número da última versão e mostra um aviso com o link da página da versão. Não envia nada do seu computador e nunca baixa nem instala sozinho |
| **Copiar ou salvar resultados** | Todo resultado pode ser copiado ou salvo em arquivo de texto |
| **Feito para todo mundo** | Uma pergunta na tela inicial: *estou protegido?* Verde, amarelo ou vermelho, sempre com texto e com o botão que resolve. O que é técnico fica em **Avançado** |
| **Do seu jeito** | 10 temas de cores, fundo que se mexe devagar, 5 idiomas (English, Português, Español, Français, Deutsch) seguindo o Windows, e continua rodando na bandeja quando você fecha a janela |

<p align="center">
<img src="assets/screenshots/07-themes-and-languages.png" alt="Cinco temas de cores e a interface em alemão" width="100%">
</p>

<details>
<summary><b>Mais capturas de tela</b></summary>

<p align="center">
<img src="assets/screenshots/03-protections.png" alt="Tela Proteções com liga e desliga" width="49%">
<img src="assets/screenshots/04-history.png" alt="Histórico com uma detecção do Windows Defender" width="49%">
<img src="assets/screenshots/05-audits.png" alt="Auditorias: drivers, Windows, senhas, câmera, extensões e DNS" width="49%">
<img src="assets/screenshots/06-appearance.png" alt="Aparência: temas, fundo animado e idioma" width="49%">
</p>

As capturas usam dados inventados.
</details>

## Baixar e instalar

1. Baixe o `MortalBow-Setup.exe` na página de [Releases](../../releases).
2. Confira com o `SHA256SUMS.txt` da mesma release:
   ```powershell
   Get-FileHash .\MortalBow-Setup.exe -Algorithm SHA256
   ```
3. Abra e clique em **Instalar**. Ele pede administrador, liga a proteção e coloca o **MortalBow** no Menu Iniciar.

O instalador **ainda não** tem assinatura digital, então o SmartScreen pode avisar: *Mais informações → Executar assim mesmo*.

Para remover: **Configurações → Aplicativos → Aplicativos instalados → MortalBow → Desinstalar**.

## Limites que você deve conhecer

- **Sem driver de kernel próprio.** Não dá para barrar um arquivo *antes* de ele abrir (a verificação vem segundos depois), nem pausar uma conexão para perguntar (ela é bloqueada, você é avisado e decide para a próxima vez).
- **Um driver vulnerável já carregado vence qualquer programa comum.** A defesa real é impedir a carga: mantenha a **Integridade de memória** e a **lista de drivers vulneráveis da Microsoft** ligadas. A auditoria de drivers confere as duas.
- **Não é processo protegido.** Um malware com administrador pode parar o serviço. As regras de firewall ficam e o Windows reinicia o serviço, mas nada garante proteção contra quem já é administrador.
- **Comportamento, ransomware e câmera são avisos, não bloqueios.** O aviso chega depois que a ação começou. Quem impede o ransomware de alterar seus arquivos é o **Acesso controlado a pastas** do Windows; a auditoria do Windows cobra que esteja ligado.
- **Sem base de assinaturas de antivírus.** Detecta o que está nas listas e regras; o volume fica com o Defender.
- **O bloqueio é por IP, não por domínio.** Arquivos compactados não são abertos. A lista de IPs maliciosos é um retrato da data da versão.
- **A instalação liga a auditoria de criação de processos do Windows, com linha de comando.** O log de Segurança cresce mais rápido, e linhas de comando podem conter senhas digitadas em comandos. Só administradores leem esse log.
- **Triturar arquivo em SSD** não garante que o dado antigo sumiu do disco.

## Linha de comando

Tudo o que o app faz também está no `mortalbow.exe`, em `C:\Program Files\MortalBow`:

```
mortalbow status
mortalbow scan C:\Users\voce\Downloads
mortalbow drivers
mortalbow harden --fix
mortalbow extensions
mortalbow dns
mortalbow fw modo restrito
mortalbow fw permitir "C:\Program Files\App\app.exe"
mortalbow fw zona ativar ips-maliciosos
mortalbow isolate on
mortalbow protect add C:\Users\voce\Documents
```

`mortalbow help` lista todos os comandos. Os que mudam a proteção pedem terminal de administrador.

Vêm desligadas e valem ligar depois de alguns dias de uso:
`set quarentena_automatica sim` · `set desativar_driver_suspeito sim` · `set isolamento_automatico sim`

Os dados ficam em `C:\ProgramData\MortalBow`, onde só administrador grava.

## Como é feito

- **Rust puro**, inclusive a interface ([egui](https://github.com/emilk/egui)). Cinco crates: `mb-core` (toda a lógica, `#![forbid(unsafe_code)]`), `mb-win` (a única com `unsafe`: chamadas pequenas e comentadas à API do Windows), `mb-cli` (`mortalbow.exe`: comandos e serviço), `mb-ui` (`mortalbow-ui.exe`) e `mb-setup` (o instalador).
- **A interface roda sem privilégio e só lê.** Toda mudança passa pelo `mortalbow.exe` elevado: quem autoriza é o aviso do UAC do Windows.
- **Sem telemetria.** O serviço nunca usa a rede. A interface só se conecta se você ligar o aviso de versão nova: um pedido HTTPS por dia ao `api.github.com`, pela pilha HTTP do Windows, com TLS 1.2 ou superior e sem redirecionamento. No modo restrito do firewall, permita o `mortalbow-ui.exe` para o aviso funcionar. Atualização de listas só com assinatura Ed25519 válida e versão mais nova (desligada nesta versão: ainda não há chave de assinatura publicada).
- **Dependências com versão fixa** e `Cargo.lock` no repositório. O serviço tem cerca de 240 dependências com YARA e cerca de 50 sem (`build-min.bat`).
- Executáveis com runtime C estático, Control Flow Guard e carga de DLL limitada ao `System32`.

## Compilar

Requisitos: [Rust](https://rustup.rs) (stable) com as ferramentas de build C++ do Visual Studio.

```bat
cargo test --workspace
build.bat               rem mortalbow.exe + mortalbow-ui.exe
build-instalador.bat    rem MortalBow-Setup.exe com os dois programas dentro
instalar.bat            rem instala a partir do build (desinstalar.bat remove)
```

O build vai para `target\`. Para usar outras pastas, copie `local.example.bat` para `local.bat` e edite.

## Apoie o projeto

O MortalBow é gratuito e de código aberto. Se ele te ajuda, uma doação mantém o desenvolvimento. Obrigado! 💛

| Moeda | Rede | Endereço |
|---|---|---|
| **Bitcoin (BTC)** | Bitcoin (Native SegWit) | `bc1qnkpm79xsymwn0w6gyq7hthrhd247r9pcysqs2w` |
| **Ethereum (ETH)** | Ethereum / ERC-20 | `0xaaee7cd8a131bca4372ef14823a9dfe12f2108e3` |

Envie cada moeda só para o endereço e a rede dela.

## Segurança

Achou uma vulnerabilidade? Não abra issue pública; veja o [SECURITY.md](SECURITY.md).

## Créditos

Feito por [ElChefZ](https://github.com/ElChefZ). Dados do [LOLDrivers](https://github.com/magicsword-io/LOLDrivers), [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) e [IPsum](https://github.com/stamparm/ipsum); regras com [YARA-X](https://github.com/VirusTotal/yara-x); fonte [Inter](https://github.com/rsms/inter). Lista completa: [NOTICE.md](NOTICE.md).

## Licença

[MIT](LICENSE). Dados e componentes de terceiros mantêm as próprias licenças (veja o [NOTICE.md](NOTICE.md)).
