# SAM / MCP Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de puerta de enlace SAM / MCP, construido por OVIA a partir de la vigilancia de CVE: un verificador local y sin conexión para Google OSS Agent Mesh (SAM, ahora google/agentmesh) frente a dos vulnerabilidades críticas publicadas el 19 de octubre de 2026, en un modo de versión y un modo de auditoría de configuración, que imprime un informe puntuado con una línea PASS o FLAG por cada comprobación. Nada de lo que se suministra al verificador sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para un parque, con versiones actualizadas y clasificación en todo un parque completo, es la capa de pago que se encuentra detrás.

## Historia

La infraestructura de agentes conlleva su propia superficie de exposición, y las dos vulnerabilidades de SAM, ambas con una puntuación de 9.3, cayeron directamente en el estante de operaciones de agentes de OVIA. La vigilancia nocturna de CVE verificó el par, y el verificador se construyó el 19 de noviembre de 2026 junto al verificador Java4Shell: datos de versión y archivos de configuración locales como entrada, veredictos en lenguaje sencillo como salida, sin acceso a la red en ningún momento.

# Verificador de puerta de enlace SAM / MCP

Un verificador local y sin conexión para Google OSS Agent Mesh (SAM, ahora
google/agentmesh) frente a dos vulnerabilidades críticas publicadas el
2026-10-19. Python 3, solo biblioteca estándar, sin acceso a la red.
Nada de lo que se suministra al verificador sale de la máquina.

El verificador se ejecuta en dos modos, por separado o juntos, e imprime un
informe puntuado con una línea PASS o FLAG por cada comprobación, en lenguaje sencillo.

## Uso

Modo de versión: suministre una versión de SAM:

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.2
python3 sam_mcp_check.py --version v0.1.0-alpha.9
```

Modo de auditoría de configuración: suministre un archivo local de configuración o de política
(JSON, o un archivo simple de clave/valor estilo YAML):

```bash
python3 sam_mcp_check.py --config samples/wildcard-config.json
python3 sam_mcp_check.py --config samples/fail-closed-config.json
python3 sam_mcp_check.py --config path/to/policy.yaml
```

Ambos modos juntos:

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.5 --config path/to/config.json
```

Códigos de salida: `0` cuando todas las comprobaciones pasan, `1` cuando alguna comprobación marca una observación,
`2` ante un error de uso o de entrada.

Resultado de ejemplo, modo de versión en una compilación afectada:

```text
[FLAG] CVE-2026-102503
[FLAG] CVE-2026-103091
Recommended target: move to 0.1.0-alpha.9 or later.
Score: 0 of 2 checks passed, 2 flagged.
```

## Los dos CVE

Ambos registros llevan una puntuación base CVSS 4.0 de 9.3, Crítica. Los avisos
correspondientes de GitHub llevan una puntuación base CVSS 3.1 de 9.8, Crítica. No
aparece en el registro ninguna explotación confirmada en entornos reales; la entrada de CISA ADP
marca la explotación como prueba de concepto. Ninguna afirmación de explotación
activa tiene cabida en ningún informe basado en el verificador.

### CVE-2026-102503: ingreso que omitió las comprobaciones

- Afectado: SAM 0.1.0-alpha.1 a 0.1.0-alpha.2
- Corregido: 0.1.0-alpha.3
- Aviso: GHSA-r6hp-67wp-c7jx
- Debilidades: falta de autenticación para una función crítica
  (CWE-306) y falta de autorización (CWE-862)
- Detalle: el servidor de ingreso `/libp2p-http` enrutaba las solicitudes
  directamente a los controladores de servicios de fondo sin verificar un token Biscuit
  ni la inscripción en la malla, mientras que el controlador paralelo de flujo del protocolo MCP
  aplicaba ambas comprobaciones. Un par remoto no autenticado
  podía invocar servicios de fondo registrados arbitrarios, incluidos
  servidores MCP respaldados por comandos/stdio, puntos de conexión A2A y puntos de conexión
  de inferencia.

### CVE-2026-103091: inscripción abierta, valor predeterminado con comodín

- Afectado: SAM 0.1.0-alpha.1 a 0.1.0-alpha.8
- Corregido: 0.1.0-alpha.9
- Aviso: GHSA-cgmg-9xf6-rrgw
- Debilidades: falta de autorización (CWE-862) e inicialización
  de un recurso con un valor predeterminado inseguro (CWE-1188)
- Detalle: `GET /info` divulgaba públicamente la configuración OIDC, y
  `POST /register` inscribía automáticamente a cualquier titular de un token OIDC válido
  sin filtrado de reclamaciones y sin comprobación de prohibición. La política predeterminada
  suministrada vinculaba entonces `sam:system:authenticated` a servicios
  y destinos con comodín, lo que otorgaba a un atacante inscrito acceso completo de lectura,
  escritura y ejecución en todos los nodos de fondo MCP conectados
  a través del proxy MCP.

## Qué marca el modo de auditoría de configuración

El modo de auditoría de configuración busca los patrones peligrosos de los registros
CVE en un archivo local suministrado:

1. **Vinculación de servicios con comodín**: un principal autenticado vinculado
   a servicios `["*"]`.
2. **Vinculación de destinos con comodín**: un principal autenticado vinculado
   a destinos `["*"]`.
3. **Filtrado de reclamaciones en la inscripción automática**: inscripción abierta mientras no
   aparece ningún filtrado de reclamaciones en el archivo.
4. **Comprobación de prohibición en la inscripción**: un flujo de inscripción presente mientras no
   aparece ninguna comprobación de prohibición / lista de denegación en el archivo.
5. **Postura de la política predeterminada**: una política predeterminada que se lee
   como de apertura ante fallos, o ninguna declaración predeterminada de cierre ante fallos en absoluto.
6. **Divulgación de /info sin autenticación**: un marcador `/info` público o
   sin autenticación, o configuración OIDC pública.

Las claves reconocidas incluyen `default_policy`, `auto_enroll`,
`claim_filter`, `ban_check`, `services`, `targets` y
`oidc_info_public`, en JSON o en el subconjunto simple estilo YAML que
admite el analizador (mapas anidados por indentación, escalares, listas
en línea, listas con guiones). Un ejemplo marcado con observaciones se encuentra en
`samples/wildcard-config.json`; un ejemplo limpio se encuentra en
`samples/fail-closed-config.json`.

Un PASS cubre solo la versión y el archivo suministrados. Los nodos,
archivos y comportamientos en tiempo de ejecución no examinados permanecen sin examinar, y la coincidencia de
patrones en un archivo no es una sonda en vivo de una malla en funcionamiento.

## Corrección

- Traslade cada nodo SAM a **0.1.0-alpha.9 o posterior**. Alpha.3 por sí solo
  elimina CVE-2026-102503 pero deja CVE-2026-103091 en su lugar en
  compilaciones hasta alpha.8.
- Establezca la política predeterminada en cierre ante fallos / denegación. Conceda acceso solo
  mediante vinculaciones de política explícitas, con servicios con nombre y destinos
  con nombre por principal: nunca comodines para
  `sam:system:authenticated`.
- Añada filtrado de reclamaciones a la inscripción, para que solo los tokens que lleven
  reclamaciones aprobadas puedan inscribirse, y añada una comprobación de prohibición que se ejecute antes
  de que se emita una credencial.
- Exija autenticación en `GET /info`, o elimine la configuración OIDC
  de la respuesta.
- Vuelva a ejecutar los escáneres de dependencias contra el módulo Go de SAM después
  de actualizar, porque los registros CVE son posteriores a las correcciones de septiembre
  y los escaneos anteriores no tenían ninguna entrada CVE con la que coincidir.
- Audite a los miembros inscritos después de una actualización desde una compilación afectada:
  la inscripción obtenida bajo el flujo defectuoso no se vuelve
  confiable porque el binario haya cambiado.

## Pruebas

Las pruebas unitarias sin conexión cubren los rangos de versiones (alpha.2 marcado para ambos
CVE, alpha.5 marcado solo para CVE-2026-103091, alpha.9 y posteriores
limpios), el archivo de configuración de ejemplo con comodín (marcado en cada comprobación de configuración)
y el archivo de configuración de ejemplo de cierre ante fallos (limpio), en JSON y en la
forma simple estilo YAML, además de los códigos de salida de la CLI:

```bash
python3 -m unittest test_sam_mcp_check -v
```

## Fuentes

- NVD, CVE-2026-102503: https://nvd.nist.gov/vuln/detail/CVE-2026-102503
- NVD, CVE-2026-103091: https://nvd.nist.gov/vuln/detail/CVE-2026-103091
- Tenable, CVE-2026-102503: https://www.tenable.com/cve/CVE-2026-102503
- Tenable, CVE-2026-103091: https://www.tenable.com/cve/CVE-2026-103091
- GitHub advisory GHSA-r6hp-67wp-c7jx (CVE-2026-102503): https://github.com/google/agentmesh/security/advisories/GHSA-r6hp-67wp-c7jx
- GitHub advisory GHSA-cgmg-9xf6-rrgw (CVE-2026-103091): https://github.com/google/agentmesh/security/advisories/GHSA-cgmg-9xf6-rrgw

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
