// frontend/js/layout.js
/**
 * CyberAI Shield — Navigation & Layout Manager (v2.4 Professional)
 * Handles centralized sidebar, header, and responsiveness.
 */

const pages = [
  { id: "dashboard", href: "dashboard.html",        icon: "dashboard",  label: "Dashboard"       },
  { id: "threats",   href: "threats.html",      icon: "security",   label: "Threat Intel"    },
  { id: "analytics", href: "analytics.html",    icon: "monitoring", label: "Live Analytics"  },
  { id: "reports",   href: "reports.html",      icon: "notification_important", label: "Incidents"},
  { id: "alerts",    href: "alert-rules.html",  icon: "notifications_active", label: "Alert Rules"},
  { id: "upload",    href: "upload.html",       icon: "cloud_upload", label: "Upload Logs"   },
  { id: "chatbot",   href: "chatbot.html",      icon: "smart_toy",  label: "SOC Chatbot"     },
];

function buildLayout(activePageId) {
  const body = document.body;
  
  // 1. Create App Container
  const appContainer = document.createElement("div");
  appContainer.className = "app-container";
  
  // Get User Data
  const user = (typeof Auth !== 'undefined' && Auth.getUser()) || { name: "Guest Analyst", email: "soc@cyberai.local" };
  const initials = user.name.split(" ").map(n => n[0]).join("").toUpperCase().slice(0, 2);

  // 2. Build Sidebar
  const sidebar = `
    <aside class="fixed inset-y-0 left-0 w-[260px] bg-[#020617] border-r border-white/10 flex flex-col z-50 transition-transform lg:translate-x-0 -translate-x-full" id="sidebar">
        <div class="p-6 flex items-center gap-3">
            <div class="size-10 bg-gradient-to-tr from-cyan-500 to-purple-500 rounded-xl flex items-center justify-center shadow-lg shadow-cyan-500/20">
                <span class="material-symbols-outlined text-white font-bold">shield</span>
            </div>
            <div>
                <h1 class="text-lg font-bold leading-none tracking-tight text-white orbitron">CyberAI <span class="text-cyan-400">Shield</span></h1>
                <span class="text-[10px] uppercase tracking-widest text-cyan-500/80 font-bold">v2.4 Enterprise</span>
            </div>
        </div>
        
        <nav class="flex-1 px-4 mt-4 space-y-1 overflow-y-auto no-scrollbar">
            ${pages.map(p => `
                <a href="${p.href}" class="flex items-center gap-3 px-4 py-3 rounded-xl transition-all duration-200 ${p.id === activePageId ? 'bg-cyan-500/10 text-cyan-400 border-l-2 border-cyan-400 shadow-[inset_10px_0_20px_-10px_rgba(6,182,212,0.2)]' : 'text-slate-400 hover:text-white hover:bg-white/5'}">
                    <span class="material-symbols-outlined text-xl">${p.icon}</span>
                    <span class="text-sm font-medium">${p.label}</span>
                </a>
            `).join("")}
        </nav>

        <div class="p-6 mt-auto">
            <div class="bg-gradient-to-br from-cyan-500/10 to-purple-500/10 rounded-2xl p-4 border border-white/5">
                <p class="text-[10px] text-slate-500 uppercase font-bold mb-2">System Performance</p>
                <div class="flex items-center gap-2">
                    <div class="size-2 rounded-full bg-emerald-500 animate-pulse"></div>
                    <span class="text-xs font-bold text-emerald-500">Normal Operation</span>
                </div>
            </div>
        </div>
    </aside>
  `;

  // 3. Build Header & Main Wrapper
  const mainWrapper = `
    <div class="main-wrapper">
        <header class="h-16 border-b border-white/10 bg-[#020617]/80 backdrop-blur-xl sticky top-0 z-40 px-6 lg:px-8 flex items-center justify-between">
            <button class="lg:hidden p-2 text-slate-400" onclick="toggleSidebar()">
                <span class="material-symbols-outlined">menu</span>
            </button>
            
            <div class="hidden md:flex items-center flex-1 max-w-md ml-4">
                <div class="relative w-full">
                    <span class="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-slate-500 text-sm">search</span>
                    <input class="w-full bg-white/5 border border-white/10 rounded-xl py-2 pl-10 pr-4 text-xs text-white focus:ring-1 focus:ring-cyan-500 outline-none" placeholder="Search threats..."/>
                </div>
            </div>

            <div class="flex items-center gap-4 lg:gap-6">
                <div class="flex items-center gap-2 lg:gap-3 pr-4 lg:pr-6 border-r border-white/10">
                    <button class="p-2 text-slate-400 hover:text-white relative">
                        <span class="material-symbols-outlined text-xl">notifications</span>
                        <span class="absolute top-2 right-2 size-2 bg-red-500 rounded-full border-2 border-[#020617]"></span>
                    </button>
                    <button class="p-2 text-slate-400 hover:text-white">
                        <span class="material-symbols-outlined text-xl">settings</span>
                    </button>
                </div>
                
                <div class="flex items-center gap-3">
                    <div class="hidden sm:block text-right">
                        <p class="text-xs font-bold text-white">${user.name}</p>
                        <p class="text-[10px] text-cyan-500 uppercase font-bold tracking-tighter">Level 4 Analyst</p>
                    </div>
                    <div class="size-9 rounded-full bg-gradient-to-tr from-cyan-500 to-purple-500 p-[2px] shadow-lg shadow-cyan-500/10">
                        <div class="size-full bg-[#020617] rounded-full flex items-center justify-center text-[10px] font-bold text-white uppercase">
                            ${initials}
                        </div>
                    </div>
                    <button class="ml-2 p-2 bg-red-500/10 hover:bg-red-500/20 text-red-500 rounded-lg transition-colors group" title="Logout" onclick="handleLogout()">
                        <span class="material-symbols-outlined text-xl group-hover:scale-110 transition-transform">logout</span>
                    </button>
                </div>
            </div>
        </header>
        <div class="content-area" id="page-content">
            <!-- Page content will stay here -->
        </div>
    </div>
  `;

  // Move existing content into the wrapper
  const originalContent = Array.from(body.children);
  appContainer.innerHTML = sidebar + mainWrapper;
  body.appendChild(appContainer);
  
  const contentArea = document.getElementById("page-content");
  originalContent.forEach(node => {
    if (node !== appContainer) contentArea.appendChild(node);
  });
}

function toggleSidebar() {
  const sb = document.getElementById("sidebar");
  sb.classList.toggle("-translate-x-full");
}

function handleLogout() {
    if (typeof AuthAPI !== 'undefined') {
        AuthAPI.logout();
    } else {
        localStorage.clear();
        window.location.href = 'login.html';
    }
}
