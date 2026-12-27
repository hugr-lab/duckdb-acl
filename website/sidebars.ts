import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
  docsSidebar: [
    {
      type: 'category',
      label: 'Introduction',
      collapsed: false,
      items: ['index', 'getting-started', 'concepts'],
    },
    {
      type: 'category',
      label: 'Policy',
      collapsed: false,
      items: ['management-sql', 'functions', 'platform-catalog', 'policy-catalog'],
    },
    {
      type: 'category',
      label: 'Identity and sign-in',
      collapsed: false,
      items: ['authentication'],
    },
    {
      type: 'category',
      label: 'Clients',
      collapsed: false,
      items: ['serving', 'clients/dbeaver', 'clients/adbc', 'clients/quack', 'clients/sql-server', 'clients/powerbi-fabric'],
    },
    {
      type: 'category',
      label: 'Operations',
      collapsed: false,
      items: ['deployment', 'observability', 'lineage'],
    },
    {
      type: 'category',
      label: 'Security',
      collapsed: false,
      items: ['security'],
    },
    {
      type: 'category',
      label: 'Reference',
      collapsed: false,
      items: ['settings'],
    },
    'development',
  ],
};

export default sidebars;
