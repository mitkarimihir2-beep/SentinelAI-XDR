import React, { createContext, useContext, useState, useEffect } from 'react';

const WebSocketContext = createContext(null);

export const WebSocketProvider = ({ children }) => {
  const [isConnected, setIsConnected] = useState(false);
  const [liveEvents, setLiveEvents] = useState([]);
  const [simulationStatus, setSimulationStatus] = useState(null);

  useEffect(() => {
    let ws = null;
    let timer = null;

    const connect = () => {
      try {
        ws = new WebSocket('ws://localhost:8000/ws/threats');

        ws.onopen = () => {
          setIsConnected(true);
          console.log('[WS] Connected to Gateway Threat Stream');
        };

        ws.onmessage = (event) => {
          try {
            const parsed = JSON.parse(event.data);
            if (parsed.event_type === 'LIVE_THREAT_EVENT') {
              setLiveEvents((prev) => [parsed.data, ...prev.slice(0, 49)]);
            } else if (parsed.event_type === 'SIMULATION_ATTACK_STARTED') {
              setSimulationStatus(parsed.data);
            }
          } catch (e) {
            console.error('[WS] Parse error:', e);
          }
        };

        ws.onclose = () => {
          setIsConnected(false);
          // Try reconnect after 3 seconds
          timer = setTimeout(connect, 3000);
        };

        ws.onerror = () => {
          setIsConnected(false);
          ws.close();
        };
      } catch (e) {
        setIsConnected(false);
        timer = setTimeout(connect, 3000);
      }
    };

    connect();

    return () => {
      if (ws) ws.close();
      if (timer) clearTimeout(timer);
    };
  }, []);

  return (
    <WebSocketContext.Provider value={{ isConnected, liveEvents, simulationStatus }}>
      {children}
    </WebSocketContext.Provider>
  );
};

export const useWebSocket = () => useContext(WebSocketContext);
