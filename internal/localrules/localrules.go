// Package localrules provides offline, editable firewall detections.
package localrules

import _ "embed"

type Rule struct {
	Name, Kind, Source, Description string
}

//go:embed denied.yml
var denied string

//go:embed remote.yml
var remote string

//go:embed volume.yml
var volume string

//go:embed smb.yml
var smb string

//go:embed dns.yml
var dns string

//go:embed auth.yar
var auth string

func List() []Rule {
	return []Rule{
		{"Denegaciones de red", "sigma", denied, "Eventos bloqueados o rechazados por la política del firewall."},
		{"Acceso remoto permitido", "sigma", remote, "Tráfico aceptado hacia puertos habituales de SSH, RDP o VNC."},
		{"Sesión de gran volumen", "sigma", volume, "Al menos 100 MiB en un registro. El total puede incluir ambos sentidos."},
		{"SMB fuera de redes privadas", "sigma", smb, "TCP permitido hacia el puerto 445 desde una dirección privada a una no privada."},
		{"DNS fuera de redes privadas", "sigma", dns, "Tráfico permitido a puertos 53 o 853. Ajusta las exclusiones a tus resolutores."},
		{"Fallos de autenticación", "yara", auth, "Mensajes de fallo de acceso en el texto original, incluso sin columnas normalizadas."},
	}
}
