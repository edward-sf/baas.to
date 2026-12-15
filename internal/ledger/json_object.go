package ledger

import (
	"encoding/json"

	"github.com/danielgtaylor/huma/v2"
)

// JSONObject wraps raw PostgreSQL JSONB object bytes without decoding numbers through
// float64, while declaring OpenAPI 3.1 `"type": "object"` (`Record<string, unknown>`).
type JSONObject json.RawMessage

// MarshalJSON emits the raw JSON object bytes (defaulting empty values to `{}`).
func (j JSONObject) MarshalJSON() ([]byte, error) {
	if len(j) == 0 {
		return []byte(`{}`), nil
	}
	return []byte(j), nil
}

// UnmarshalJSON copies raw JSON bytes verbatim without float64 coercion.
func (j *JSONObject) UnmarshalJSON(data []byte) error {
	if j == nil {
		return nil
	}
	*j = append((*j)[:0], data...)
	return nil
}

// Schema implements huma.SchemaProvider so OpenAPI 3.1 emits `"type": "object"` for JSONB fields.
func (JSONObject) Schema(_ huma.Registry) *huma.Schema {
	return &huma.Schema{
		Type:                 huma.TypeObject,
		AdditionalProperties: true,
	}
}
