<?php

namespace OPNsense\IpsDashboard;

class ReportsController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/IpsDashboard/reports');
    }
}
