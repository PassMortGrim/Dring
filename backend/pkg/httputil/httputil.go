// Package httputil fournit des helpers de décodage JSON minimaux.
package httputil

import "encoding/json"

// ParseMap décode un corps JSON en map générique.
func ParseMap(body []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// Str extrait une chaîne de la map (valeur vide si absente ou mauvais type).
func Str(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

// Bool extrait un booléen de la map (false si absent ou mauvais type).
func Bool(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}
