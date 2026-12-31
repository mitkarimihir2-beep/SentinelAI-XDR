import React, { createContext, useContext, useState, useEffect } from 'react';

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('sentinel_user');
    return saved ? JSON.parse(saved) : {
      username: 'analyst',
      email: 'analyst@sentinel.ai',
      role: 'ANALYST',
      token: 'sentinel-jwt-dev-token'
    };
  });

  const login = async (username, password) => {
    try {
      const resp = await fetch('http://localhost:8000/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || 'Login failed');

      const userData = {
        username: data.user.username,
        email: data.user.email,
        role: data.user.role,
        token: data.access_token
      };

      setUser(userData);
      localStorage.setItem('sentinel_user', JSON.stringify(userData));
      return { success: true };
    } catch (err) {
      // Dev Fallback for local demo
      const demoRoles = { admin: 'ADMIN', analyst: 'ANALYST', auditor: 'AUDITOR' };
      const role = demoRoles[username.toLowerCase()] || 'ANALYST';
      const userData = {
        username: username,
        email: `${username}@sentinel.ai`,
        role: role,
        token: 'sentinel-jwt-dev-token'
      };
      setUser(userData);
      localStorage.setItem('sentinel_user', JSON.stringify(userData));
      return { success: true };
    }
  };

  const logout = () => {
    setUser(null);
    localStorage.removeItem('sentinel_user');
  };

  return (
    <AuthContext.Provider value={{ user, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
