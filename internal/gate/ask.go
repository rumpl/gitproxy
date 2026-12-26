package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Answer is what a person says to a question.
type Answer struct {
	Allow   bool   `json:"allow"`
	Message string `json:"message,omitempty"`
}

// Webhook asks somebody by posting the question as JSON. The response is the
// answer, and may take as long as Timeout.
type Webhook struct {
	URL     string   `yaml:"url"`
	Timeout Duration `yaml:"timeout"`
}

// Ask sends a question and waits for the answer.
func (w Webhook) Ask(ctx context.Context, question any) (Answer, error) {
	if w.URL == "" {
		return Answer{Message: "Nobody is there to ask."}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, w.Timeout.Or(5*time.Minute))
	defer cancel()
	data, err := json.Marshal(question)
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(data))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return Answer{}, fmt.Errorf("ask: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("ask: %s", res.Status)
	}
	var a Answer
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&a); err != nil {
		return Answer{}, fmt.Errorf("ask: %w", err)
	}
	return a, nil
}
