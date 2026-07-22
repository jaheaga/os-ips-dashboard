<?php

namespace OPNsense\IpsDashboard;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/IpsDashboard/index');
    }

    public function reportsAction()
    {
        $this->view->pick('OPNsense/IpsDashboard/reports');
    }
}
