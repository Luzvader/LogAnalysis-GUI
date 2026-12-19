// Package localrules provides offline, editable firewall detections.
package localrules

import (
	"embed"
	"slices"
	"strings"

	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
	"gopkg.in/yaml.v3"
)

type Rule struct {
	Name, Kind, Source, Description string
	Origin, Author                  string
	Fields                          []string
}

//go:embed *.yml *.yar public/sigma/*.yml public/yara/*.yar
var files embed.FS

func template(file, name, description string, fields ...string) Rule {
	b, err := files.ReadFile(file)
	if err != nil {
		panic(err)
	}
	r := Rule{Name: name, Description: description, Source: string(b), Fields: fields, Kind: "sigma", Origin: "LogAnalysis"}
	if strings.HasSuffix(file, ".yar") {
		r.Kind = "yara"
	}
	switch {
	case strings.HasPrefix(file, "public/sigma/"):
		var meta struct{ Title, Description string }
		if err := yaml.Unmarshal(b, &meta); err != nil {
			panic(err)
		}
		r.Name, r.Description, r.Origin = meta.Title, meta.Description, "SigmaHQ"
	case strings.HasPrefix(file, "public/yara/"):
		r.Origin = "signature-base"
	}
	r.Author = rules.Authors(r.Kind, r.Source)
	return r
}

var library = []Rule{
	template("denied.yml", "Denegaciones de red", "Eventos bloqueados o rechazados por la política del firewall.", "action"),
	template("remote.yml", "Acceso remoto permitido", "Tráfico aceptado hacia puertos habituales de SSH, RDP o VNC.", "action", "protocol", "dst_port"),
	template("volume.yml", "Sesión de gran volumen", "Al menos 100 MiB en un registro. El total puede incluir ambos sentidos.", "bytes"),
	template("smb.yml", "SMB fuera de redes privadas", "TCP permitido hacia el puerto 445 desde una dirección privada a una no privada.", "src_ip", "dst_ip", "action", "protocol", "dst_port"),
	template("dns.yml", "DNS fuera de redes privadas", "Tráfico permitido a puertos 53 o 853. Ajusta las exclusiones a tus resolutores.", "src_ip", "dst_ip", "action", "protocol", "dst_port"),
	template("auth.yar", "Fallos de autenticación", "Mensajes de fallo de acceso en el texto original, incluso sin columnas normalizadas."),
	template("public/sigma/net_firewall_cleartext_protocols.yml", "", "", "dst_port", "action|blocked"),
	template("public/sigma/zeek_rdp_public_listener.yml", "", "", "src_ip", "dst_port", "protocol", "action"),
	template("public/sigma/net_dns_external_service_interaction_domains.yml", "", "", "query"),
	template("public/sigma/net_dns_pua_cryptocoin_mining_xmr.yml", "", "", "query"),
	template("public/sigma/net_dns_wildcard_dns_service.yml", "", "", "query"),
	template("public/sigma/proxy_ua_cryptominer.yml", "", "", "user_agent"),
	template("public/sigma/proxy_ua_rclone.yml", "", "", "user_agent"),
	template("public/sigma/proxy_raw_paste_service_access.yml", "", "", "url"),
	template("public/sigma/zeek_http_webdav_put_request.yml", "", "", "user_agent", "method", "dst_ip"),
	template("public/yara/stratum.yar", "URI de minería Stratum", "Busca referencias a Stratum en el texto de la sesión o de la URL."),
	template("public/yara/jndi.yar", "Referencias JNDI en HTTP", "Registros web y WAF que conservan las cadenas de la solicitud original."),
	template("public/yara/screenconnect.yar", "Solicitudes de ScreenConnect", "Patrones HTTP históricos de 2024 en registros de proxy o servidor web."),
	template("public/yara/servu.yar", "Direcciones IP de Serv-U", "Indicadores históricos de julio de 2021. Contrasta la fecha y el sentido del tráfico."),
	template("public/yara/tg3390.yar", "Dominios asociados a TG-3390", "Indicadores de 2015 en texto DNS, SNI o HTTP. Verifica la fecha y la titularidad."),
}

func List() []Rule { return slices.Clone(library) }
