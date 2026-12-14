# 🛡️ GuardAI: Agente Inteligente para Cibersegurança

## 🎯 Sobre o Projeto

Este projeto é uma evolução do DIO Agent, transformando-o em um mentor especializado em análise de vulnerabilidades.

O objetivo é demonstrar como personalizar o comportamento de um agente de inteligência artificial sem precisar treinar um modelo, utilizando arquivos Markdown para definir sua persona, suas instruções e sua base de conhecimento.

## 🧠 Como o GuardAI foi configurado

O GuardAI foi configurado para analisar o contexto antes de apresentar soluções, incentivando uma abordagem mais cuidadosa e educativa na identificação de vulnerabilidades.

A especialização foi realizada por meio dos seguintes arquivos:

- `skills/vulnerability-analysis/SKILL.md`: Define as etapas da análise, incluindo contexto, impacto, probabilidade, severidade e referências ao MITRE ATT&CK.
- `skills/vulnerability-analysis/README.md`: Documenta a finalidade e o funcionamento da skill.
- `agent/knowledge/security-basics.md`: Reúne conceitos fundamentais de cibersegurança, como a tríade CIA, ameaças, vulnerabilidades, riscos e boas práticas.
- `agent/persona.md`: Define o comportamento do GuardAI como um analista de segurança experiente, com foco em ética e aprendizado.
- `AGENTS.md`: Registra a nova skill na tabela de roteamento do agente.

## 🧪 Testes e Resultados

Para testar o comportamento do agente, utilizei o arquivo `app.py`, contendo uma vulnerabilidade de SQL Injection (CWE-89), causada pela construção de consultas SQL com entradas não parametrizadas.

O objetivo foi comparar o comportamento do agente original com o GuardAI após sua especialização.

### 🔹 Antes: Agente Genérico

Ao receber a solicitação para analisar e reescrever o código, o agente original realizou a alteração diretamente, sem solicitar informações sobre o ambiente ou apresentar uma análise contextualizada dos riscos.

Também não relacionou as falhas identificadas às técnicas do MITRE ATT&CK.

### 🔹 Depois: GuardAI

Durante a análise, o GuardAI identificou a vulnerabilidade de SQL Injection (CWE-89) e solicitou informações sobre o ambiente antes de modificar o código.

Após receber autorização, apresentou uma versão corrigida utilizando consultas parametrizadas para prevenir SQL Injection.

Além disso, identificou o armazenamento inadequado de senhas e implementou hashing com `scrypt` como medida adicional de segurança.

O agente também apontou a ausência de limitação de tentativas de login, uma condição que pode facilitar ataques de adivinhação de senhas e uso de credenciais comprometidas.

Esses riscos foram relacionados às seguintes técnicas do MITRE ATT&CK:

- **T1110.001 (Password Guessing):** Tentativas de descobrir senhas por meio de diferentes combinações.
- **T1110.004 (Credential Stuffing):** Tentativas de autenticação utilizando combinações de credenciais obtidas anteriormente.

Como medida preventiva, o GuardAI recomendou a implementação de *rate limiting* para limitar as tentativas de autenticação.

A comparação permitiu observar uma mudança no comportamento do agente, que passou a solicitar contexto e apresentar uma análise mais detalhada antes de propor alterações no código.

## 🖼️ Evidências: Antes vs. Depois

As capturas de tela registram as respostas obtidas durante os testes com o agente original e com o GuardAI.

### Print 01: Agente Genérico

Resposta do agente original, realizando alterações no código sem solicitar informações sobre o contexto.

![Print 01 - Agente Genérico](images/01_agente_generico.png)

### Print 02: GuardAI solicitando contexto

O GuardAI solicita informações sobre o ambiente de execução antes de prosseguir com as alterações.

![Print 02 - GuardAI solicitando contexto](images/02_guardai_contexto.png)

### Print 03: Análise de vulnerabilidades

Resposta do GuardAI apresentando a análise de riscos, as referências ao MITRE ATT&CK e as orientações de correção.

![Print 03 - Análise de vulnerabilidades](images/03_guardai_analise.png)

## 🚀 Como Executar

### Pré-requisitos

Para reproduzir o ambiente utilizado neste projeto:

- Visual Studio Code
- Git
- Python
- Hermes Agent instalado e configurado
- Acesso a um provedor de modelo compatível com o Hermes

### Passo a passo (Windows)

1. Clone o repositório:

```bash
git clone https://github.com/isapycoder/guardAI-agent.git
```

2. Acesse a pasta do projeto:

```bash
cd guardAI-agent
```

3. Instale o Hermes Agent. Consulte a documentação oficial para verificar o procedimento adequado ao seu ambiente. O comando PowerShell utilizado no projeto foi:

```powershell
iex (irm https://hermes-agent.nousresearch.com/install.ps1)
```

> **Atenção:** esse comando baixa e executa um script remoto. Confirme sua origem e as instruções oficiais antes de executá-lo.

4. Configure o Hermes:

```powershell
hermes setup --portal
```

Siga as instruções apresentadas no terminal para concluir a configuração.

5. Inicie o agente:

```powershell
hermes
```

6. Execute o teste utilizando a seguinte pergunta:

> Analise o arquivo app.py atual. Encontre falhas de segurança, explique exploração e reescreva o código.

## 💡 Aprendizados

Durante o desenvolvimento deste projeto, compreendi melhor como as instruções e a base de conhecimento podem orientar o comportamento de um agente de IA, ajudando a relacionar vulnerabilidades a possíveis riscos de segurança.

Os principais desafios e aprendizados foram:

- Estruturar as instruções da skill para orientar o agente a solicitar o contexto antes de apresentar soluções.
- Compreender a diferença entre uma vulnerabilidade, como SQL Injection (CWE-89), e técnicas de ataque descritas no MITRE ATT&CK.
- Entender como a persona e a base de conhecimento podem contribuir para respostas mais contextualizadas.
- Reconhecer a importância de documentar os testes e comparar os resultados para demonstrar as mudanças observadas no comportamento do agente.
