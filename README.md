# ARP Spoofing Detector

<p>
   <img src="http://img.shields.io/static/v1?label=STATUS&message=CONCLU%C3%8DDO&color=GREEN&style=for-the-badge"/>
</p>

### Tópicos

- [Descrição do projeto](#descrição-do-projeto)

- [Funcionalidades](#funcionalidades)

- [Tecnologias utilizadas](#tecnologias-utilizadas)

- [Acesso ao projeto](#acesso-ao-projeto)

- [Abrir e executar o projeto](#abrir-e-executar-o-projeto)

- [Desenvolvedores](#desenvolvedores)

## Descrição do projeto

<p align="justify">
Ferramenta defensiva de Blue Team / Network Security em Python puro (sem dependências externas) projetada para detectar ataques de ARP Spoofing e Man-in-the-Middle (MITM) em redes locais. Monitora a tabela ARP do sistema (Linux <code>/proc/net/arp</code> / <code>ip neigh</code> e Windows/macOS <code>arp -a</code>), identifica endereços MAC duplicados ou alterações suspeitas de mapeamento IP↔MAC em tempo real e exporta relatórios em JSON.
</p>

## Funcionalidades

:heavy_check_mark: `Detecção de MAC duplicado:` identifica imediatamente quando um mesmo endereço MAC responde por múltiplos IPs (sinal clássico de ARP poisoning / MITM).

:heavy_check_mark: `Monitoramento contínuo (--watch):` acompanha a tabela ARP em intervalos configuráveis e alerta se qualquer IP alterar seu MAC de origem.

:heavy_check_mark: `Zero dependências externas:` desenvolvido 100% com a biblioteca padrão do Python, multiplataforma (Linux, Windows e macOS).

:heavy_check_mark: `Exportação de relatório (--json):` gera evidências estruturadas em JSON para auditoria e integração com SOC.

:heavy_check_mark: `Modo demonstração (--demo):` permite testar a detecção de ataque MITM offline em qualquer ambiente.

## Tecnologias utilizadas
<p>
<img align="center" alt="Renato-Python" height="30" width="40" src="https://raw.githubusercontent.com/devicons/devicon/master/icons/python/python-original.svg">
<img align="center" alt="Renato-Linux" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/linux/linux-original.svg">
<img align="center" alt="Renato-Git" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/git/git-original.svg">
</p>

## Acesso ao projeto

Você pode [acessar o código fonte do projeto](https://github.com/renthus/arp-spoofing-detector).

## Abrir e executar o projeto

```bash
git clone https://github.com/renthus/arp-spoofing-detector.git
cd arp-spoofing-detector

# Testar em modo demonstração (simula detecção de ARP Spoofing / MITM)
python3 main.py --demo

# Inspecionar a tabela ARP real da máquina
python3 main.py

# Monitoramento contínuo a cada 5 segundos com exportação JSON
python3 main.py --watch 5 --json arp_alerts.json
```

## Desenvolvedores
| [<img src="https://avatars.githubusercontent.com/u/49447595?v=4" width=115><br><sub>Renato Maldonado</sub>](https://github.com/renthus)
| :---: |
