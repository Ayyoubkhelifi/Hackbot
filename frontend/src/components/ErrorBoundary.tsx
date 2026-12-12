import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("HackBot page crashed", error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="page">
          <div className="tac-panel stack" role="alert">
            <div>
              <h1 className="page-title">This page hit an error</h1>
              <p className="page-sub">
                Your project data is safe. Try the page again, or use the sidebar to switch to another view.
              </p>
            </div>
            <pre className="dump" style={{ margin: 0, maxHeight: 240, whiteSpace: "pre-wrap" }}>
              {this.state.error.message}
            </pre>
            <div className="row">
              <button type="button" onClick={() => this.setState({ error: null })}>
                Try again
              </button>
              <button type="button" className="ghost" onClick={() => window.location.reload()}>
                Reload app
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
